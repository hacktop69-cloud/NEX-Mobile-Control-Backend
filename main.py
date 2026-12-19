import os
import json
import time
import hmac
import base64
import hashlib
import secrets
import asyncio
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from fastapi import (
    FastAPI, WebSocket, WebSocketDisconnect, Header, HTTPException,
    Depends, Request, Form
)
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------
# NEX Mobile Control Backend
# Version: 0.3.0
#
# IMPORTANT:
# - Screen/camera/microphone capture must be started by the Android user.
# - This server only relays media that an authenticated device sends after
#   the device has recorded the appropriate local consent.
# - The admin dashboard is view-only; it cannot start phone sensors.
# ---------------------------------------------------------------------

APP_VERSION = "0.4.0"
app = FastAPI(title="NEX Mobile Control API", version=APP_VERSION)

API_KEY = os.getenv("API_KEY", "").strip()  # Legacy compatibility, optional.
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "Naeem")
ADMIN_SESSION_SECRET = os.getenv(
    "ADMIN_SESSION_SECRET", ADMIN_PASSWORD
).encode("utf-8")
COOKIE_NAME = "nex_admin_session"
ADMIN_SESSION_SECONDS = 30 * 24 * 60 * 60

ONLINE_TIMEOUT = 90
MAX_MESSAGE_SIZE = 5 * 1024 * 1024
MAX_DEVICE_ID_LENGTH = 128

devices: Dict[str, Dict[str, Any]] = {}
sessions: Dict[str, Dict[str, Any]] = {}
data_lock = asyncio.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_online(device: dict) -> bool:
    return time.time() - device.get("last_seen_ts", 0) <= ONLINE_TIMEOUT


def public_device(device: dict) -> dict:
    return {
        "device_id": device["device_id"],
        "name": device.get("name", "Android Device"),
        "model": device.get("model", ""),
        "registered_at": device.get("registered_at"),
        "last_seen": device.get("last_seen"),
        "online": is_online(device),
        "consent_granted": device.get("consent_granted", False),
        "screen_share_approved": device.get("screen_share_approved", False),
        "audio_approved": device.get("audio_approved", False),
    }


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def make_admin_cookie() -> str:
    payload = f"{int(time.time())}.{secrets.token_urlsafe(12)}"
    signature = hmac.new(
        ADMIN_SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256
    ).digest()
    return _b64url(payload.encode("utf-8")) + "." + _b64url(signature)


def verify_admin_cookie(value: Optional[str]) -> bool:
    if not value or "." not in value:
        return False
    try:
        encoded_payload, encoded_sig = value.split(".", 1)
        payload_bytes = _unb64url(encoded_payload)
        supplied_sig = _unb64url(encoded_sig)
        expected_sig = hmac.new(
            ADMIN_SESSION_SECRET, payload_bytes, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(supplied_sig, expected_sig):
            return False
        issued_text, _nonce = payload_bytes.decode("utf-8").split(".", 1)
        issued = int(issued_text)
        age = int(time.time()) - issued
        return 0 <= age <= ADMIN_SESSION_SECONDS
    except Exception:
        return False


async def require_admin(request: Request):
    if not verify_admin_cookie(request.cookies.get(COOKIE_NAME)):
        raise HTTPException(status_code=401, detail="Admin login required")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_device_token(device: Optional[dict], token: Optional[str]) -> bool:
    if not device or not token:
        return False
    stored = device.get("device_token_hash", "")
    return bool(stored) and hmac.compare_digest(stored, token_hash(token))


async def get_device(device_id: str) -> Optional[dict]:
    async with data_lock:
        return devices.get(device_id)


async def require_device_or_legacy_key(
    device_id: str,
    x_device_token: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    device = await get_device(device_id)
    if verify_device_token(device, x_device_token):
        return
    if API_KEY and x_api_key and hmac.compare_digest(x_api_key, API_KEY):
        return
    raise HTTPException(status_code=401, detail="Valid device token required")


async def websocket_auth(
    websocket: WebSocket, device_id: str, role: str
) -> bool:
    # Legacy API key remains supported when configured.
    legacy_key = websocket.headers.get("x-api-key", "")
    if API_KEY and legacy_key and hmac.compare_digest(legacy_key, API_KEY):
        return True

    if role == "viewer":
        return verify_admin_cookie(websocket.cookies.get(COOKIE_NAME))

    device_token = websocket.headers.get("x-device-token", "")
    device = await get_device(device_id)
    if verify_device_token(device, device_token):
        return True

    # Optional first-message authentication for older WebSocket clients.
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=8)
        if len(raw.encode("utf-8")) > 4096:
            return False
        message = json.loads(raw)
        if message.get("type") == "auth":
            supplied = str(message.get("device_token", "") or message.get("api_key", ""))
            device = await get_device(device_id)
            if verify_device_token(device, supplied):
                return True
            if API_KEY and hmac.compare_digest(supplied, API_KEY):
                return True
    except Exception:
        return False
    return False


class RegisterRequest(BaseModel):
    # The Android app should generate and persist a random UUID once.
    # If omitted, the server generates an ID and returns it to the app.
    device_id: Optional[str] = Field(default=None, min_length=1, max_length=MAX_DEVICE_ID_LENGTH)
    name: str = Field(default="Android Device", max_length=100)
    model: str = Field(default="", max_length=100)


class HeartbeatRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=MAX_DEVICE_ID_LENGTH)


class ConsentRequest(BaseModel):
    consent_granted: bool
    screen_share_approved: bool = False
    audio_approved: bool = False


def channel_is_approved(device: dict, payload: dict) -> bool:
    kind = payload.get("type")
    if not device.get("consent_granted", False):
        return False
    if kind == "frame":
        return bool(device.get("screen_share_approved", False))
    if kind == "audio_chunk":
        return bool(device.get("audio_approved", False))
    return False


def validate_payload(payload: dict) -> Optional[str]:
    kind = payload.get("type")
    if kind == "frame":
        data = payload.get("data")
        allowed = (
            "data:image/jpeg;base64,",
            "data:image/png;base64,",
            "data:image/webp;base64,",
        )
        if not isinstance(data, str) or not data.startswith(allowed):
            return "Unsupported screen frame format"
    elif kind == "audio_chunk":
        data = payload.get("data")
        if not isinstance(data, str) or not data.startswith("data:audio/"):
            return "audio_chunk data must be a base64 data URL"
        if ";base64," not in data[:100]:
            return "audio_chunk must use base64 data URL encoding"
    else:
        return "Unsupported payload type"
    return None


async def broadcast(device_id: str, message: dict):
    async with data_lock:
        session = sessions.get(device_id)
        viewers = list(session.get("viewers", set())) if session else []
    disconnected = []
    for viewer in viewers:
        try:
            await viewer.send_json(message)
        except Exception:
            disconnected.append(viewer)
    if disconnected:
        async with data_lock:
            session = sessions.get(device_id)
            if session:
                for viewer in disconnected:
                    session["viewers"].discard(viewer)


def clear_approvals(device: dict):
    device["screen_share_approved"] = False
    device["audio_approved"] = False


@app.get("/")
async def home():
    return {
        "name": "NEX Mobile Control API",
        "version": APP_VERSION,
        "status": "online",
        "time": utc_now(),
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "version": APP_VERSION}


# ---------------------------------------------------------------------
# Admin login and dashboard
# ---------------------------------------------------------------------

LOGIN_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEX Admin Login</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;
background:#07111f;color:#eaf7ff;font-family:Arial,sans-serif;padding:20px}
.card{width:min(420px,100%);background:#102238;border:1px solid #21415b;
padding:26px;border-radius:18px;box-shadow:0 18px 55px #0006}
h1{color:#24d9ff;margin-top:0}input,button{width:100%;padding:14px;margin-top:12px;
border-radius:9px;font-size:16px}input{background:#07111f;color:white;border:1px solid #31516a}
button{border:0;background:#08bde8;color:#00131e;font-weight:bold;cursor:pointer}
#error{color:#ff9b9b;min-height:20px}
</style></head><body><main class="card"><h1>NEX Admin</h1>
<p>Sign in to view registered devices.</p>
<form id="login"><input id="password" type="password" placeholder="Admin password" required>
<button type="submit">Login</button></form><p id="error"></p></main>
<script>
document.getElementById("login").addEventListener("submit",async e=>{
 e.preventDefault();const p=document.getElementById("password").value;
 const body=new URLSearchParams();body.set("password",p);
 const r=await fetch("/admin/login",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body});
 if(r.ok){location.href="/admin";}else{document.getElementById("error").textContent="Incorrect password";}
});
</script></body></html>"""

ADMIN_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEX Admin Dashboard</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#07111f;color:#eaf7ff;font-family:Arial,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:18px 22px;
background:#0d1c2e;border-bottom:1px solid #1d3a52;position:sticky;top:0;z-index:2}
h1,h2,h3{margin-top:0}h1{font-size:21px;color:#24d9ff}
button{border:0;border-radius:8px;padding:10px 14px;background:#08bde8;color:#00131e;font-weight:bold;cursor:pointer}
main{max-width:1100px;margin:auto;padding:18px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.card{background:#102238;border:1px solid #21415b;border-radius:13px;padding:16px;margin-bottom:14px}
.device{cursor:pointer}.device:hover{border-color:#24d9ff}.muted{color:#9bb2c5;font-size:13px}
.online{color:#61e6a7}.offline{color:#ff9b9b}.pill{display:inline-block;border-radius:20px;padding:4px 9px;background:#19374c;font-size:12px}
#detail{display:none}.media{width:100%;max-height:55vh;object-fit:contain;background:#02070d;border-radius:9px}
.mediaBox{min-height:100px}.back{background:#29445b;color:white;margin-bottom:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto}
@media(max-width:550px){header{padding:14px}main{padding:12px}}
</style></head><body>
<header><h1>NEX Mobile Control — Admin</h1><button id="logout">Logout</button></header>
<main>
<section id="listView"><h2>All Devices</h2><p class="muted" id="summary">Loading devices...</p><div id="devices" class="grid"></div></section>
<section id="detail"><button class="back" id="back">← All Devices</button><h2 id="deviceTitle">Device</h2>
<p class="muted" id="deviceMeta"></p>
<div class="card"><h3>Screen Share</h3><p id="screenState">Waiting for device...</p><img id="screen" class="media" alt="Approved screen share" hidden></div>
<div class="card"><h3>Live Voice / Audio</h3><p id="audioState">Waiting for approved audio...</p><audio id="audio" controls></audio><p class="muted">Audio chunks are queued in order. Tap Play if the browser does not autoplay.</p></div>
<div class="card"><h3>Live Events</h3><pre id="events"></pre></div>
</section></main>
<script>
let selected=null,ws=null,refreshHandle=null,audioQueue=[],audioBusy=false;
const $=id=>document.getElementById(id);
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
async function loadDevices(){
 const r=await fetch("/admin/api/devices");if(r.status===401){location.href="/admin";return;}
 const d=await r.json();$("summary").textContent=d.count+" registered device(s)";
 $("devices").innerHTML="";
 (d.devices||[]).forEach(x=>{
  const el=document.createElement("article");el.className="card device";
  el.innerHTML=`<h3>${esc(x.name)}</h3><p class="${x.online?"online":"offline"}">${x.online?"● Online":"● Offline"}</p>
  <p class="muted">${esc(x.model||"Android")}</p><p class="muted">Last seen: ${esc(x.last_seen||"Never")}</p>
  <span class="pill">${esc(x.device_id)}</span>`;
  el.onclick=()=>openDevice(x);$("devices").appendChild(el);
 });
}
function openDevice(d){
 selected=d.device_id;$("listView").style.display="none";$("detail").style.display="block";
 $("deviceTitle").textContent=d.name;$("deviceMeta").textContent=d.device_id+" · Last seen: "+(d.last_seen||"Never");
 $("screenState").textContent=d.screen_share_approved?"Approved — waiting for frames":"Not approved";
 $("audioState").textContent=d.audio_approved?"Approved — waiting for audio":"Audio not approved";
 $("screen").hidden=true;audioQueue=[];audioBusy=false;$("audio").removeAttribute("src");$("audio").load();$("events").textContent="";
 connectViewer(d.device_id);
}
function log(x){$("events").textContent=(JSON.stringify(x)+"\n"+$("events").textContent).slice(0,9000);}
function connectViewer(id){
 if(ws)ws.close();const proto=location.protocol==="https:"?"wss:":"ws:";
 ws=new WebSocket(proto+"//"+location.host+"/ws/session/"+encodeURIComponent(id)+"?role=viewer");
 ws.onmessage=e=>{
  let m;try{m=JSON.parse(e.data)}catch{return}log(m);
  if(m.type==="device_message"){const p=m.payload||{};
   if(p.type==="frame"){$("screen").src=p.data;$("screen").hidden=false;$("screenState").textContent="Receiving approved screen frames";}
   else if(p.type==="audio_chunk"){audioQueue.push(p.data);$("audioState").textContent="Receiving live audio";playNextAudio();}

  }else if(m.type==="consent_updated"){
   $("screenState").textContent=m.screen_share_approved?"Approved — waiting for frames":"Screen share not approved";
   $("audioState").textContent=m.audio_approved?"Approved — waiting for audio":"Audio not approved";
   if(!m.screen_share_approved)$("screen").hidden=true;
  }
 };
 ws.onclose=()=>{if(selected)$("deviceMeta").textContent+=" · Viewer disconnected";};
}
$("back").onclick=()=>{selected=null;if(ws)ws.close();$("detail").style.display="none";$("listView").style.display="block";loadDevices();};
$("logout").onclick=async()=>{await fetch("/admin/logout",{method:"POST"});location.href="/admin";};
loadDevices();refreshHandle=setInterval(()=>{if(!selected)loadDevices();},10000);
</script></body></html>"""


@app.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    if not verify_admin_cookie(request.cookies.get(COOKIE_NAME)):
        return HTMLResponse(LOGIN_HTML)
    return HTMLResponse(ADMIN_HTML)


@app.post("/admin/login")
async def admin_login(request: Request):
    # Parse standard HTML form data without requiring python-multipart.
    from urllib.parse import parse_qs
    raw_body = (await request.body()).decode("utf-8", errors="replace")
    password = parse_qs(raw_body).get("password", [""])[0]
    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Incorrect password")
    response = JSONResponse({"success": True})
    response.set_cookie(
        COOKIE_NAME,
        make_admin_cookie(),
        max_age=ADMIN_SESSION_SECONDS,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return response


@app.post("/admin/logout")
async def admin_logout():
    response = JSONResponse({"success": True})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@app.get("/admin/api/devices")
async def admin_list_devices(request: Request):
    await require_admin(request)
    async with data_lock:
        result = [public_device(d) for d in devices.values()]
    return {"success": True, "count": len(result), "devices": result}


@app.get("/admin/api/devices/{device_id}")
async def admin_device_detail(device_id: str, request: Request):
    await require_admin(request)
    async with data_lock:
        device = devices.get(device_id)
        if not device:
            raise HTTPException(status_code=404, detail="Device not found")
        return {"success": True, "device": public_device(device)}


# ---------------------------------------------------------------------
# Device registration and heartbeat
# ---------------------------------------------------------------------

@app.post("/devices/register")
async def register_device(data: RegisterRequest):
    device_id = (data.device_id or "").strip()
    if not device_id:
        device_id = secrets.token_urlsafe(24)
    if len(device_id) > MAX_DEVICE_ID_LENGTH:
        raise HTTPException(status_code=422, detail="Invalid device_id")

    new_token = None
    async with data_lock:
        device = devices.get(device_id)
        if device is None:
            # Token is returned once; only its hash is stored.
            new_token = secrets.token_urlsafe(32)
            device = {
                "device_id": device_id,
                "registered_at": utc_now(),
                "device_token_hash": token_hash(new_token),
                "consent_granted": False,
                "screen_share_approved": False,
                "audio_approved": False,
            }
            devices[device_id] = device
        device.update({
            "name": data.name,
            "model": data.model,
            "last_seen": utc_now(),
            "last_seen_ts": time.time(),
        })
        result = public_device(device)

    response = {"success": True, "device": result}
    if new_token:
        response["device_token"] = new_token
        response["token_note"] = "Store this token securely; it is only returned at first registration."
    else:
        response["token_note"] = "Device already exists. Send its saved X-Device-Token to authenticate."
    return response


@app.post("/devices/heartbeat")
async def device_heartbeat(
    data: HeartbeatRequest,
    x_device_token: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    device = await get_device(data.device_id)
    if not verify_device_token(device, x_device_token):
        if not (API_KEY and x_api_key and hmac.compare_digest(x_api_key, API_KEY)):
            raise HTTPException(status_code=401, detail="Valid device token required")
    async with data_lock:
        device = devices.get(data.device_id)
        if not device:
            raise HTTPException(status_code=404, detail="Device not registered")
        device["last_seen"] = utc_now()
        device["last_seen_ts"] = time.time()
        result = public_device(device)
    return {"success": True, "device": result}


@app.get("/devices")
async def list_devices(request: Request):
    # Private dashboard data: requires the Naeem admin session.
    await require_admin(request)
    async with data_lock:
        result = [public_device(device) for device in devices.values()]
    return {"success": True, "count": len(result), "devices": result}


@app.post("/devices/{device_id}/consent")
async def update_consent(
    device_id: str,
    data: ConsentRequest,
    _auth=Depends(require_device_or_legacy_key),
):
    async with data_lock:
        device = devices.get(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail="Device not registered")
        device["consent_granted"] = data.consent_granted
        if data.consent_granted:
            device["screen_share_approved"] = data.screen_share_approved
            device["audio_approved"] = data.audio_approved
        else:
            clear_approvals(device)
        result = public_device(device)

    await broadcast(device_id, {
        "type": "consent_updated",
        "consent_granted": result["consent_granted"],
        "screen_share_approved": result["screen_share_approved"],
        "audio_approved": result["audio_approved"],
    })
    return {"success": True, "device": result}


# ---------------------------------------------------------------------
# WebSocket media relay
# ---------------------------------------------------------------------

@app.websocket("/ws")
async def websocket_echo(websocket: WebSocket):
    # Kept for compatibility with the previous 0.2.0 backend.
    await websocket.accept()
    try:
        await websocket.send_json({"type": "connected"})
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({"type": "echo", "data": data})
    except WebSocketDisconnect:
        pass


@app.websocket("/ws/session/{device_id}")
async def device_session(websocket: WebSocket, device_id: str, role: str = "viewer"):
    if role not in ("device", "viewer"):
        await websocket.close(code=1008, reason="Invalid role")
        return

    await websocket.accept()
    if not await websocket_auth(websocket, device_id, role):
        await websocket.close(code=1008, reason="Authentication failed")
        return

    async with data_lock:
        device = devices.get(device_id)
        if device is None:
            await websocket.close(code=1008, reason="Device not registered")
            return
        session = sessions.setdefault(device_id, {"device": None, "viewers": set()})
        if role == "device":
            old = session.get("device")
            if old is not None and old is not websocket:
                try:
                    await old.close(code=1000, reason="Device reconnected")
                except Exception:
                    pass
            session["device"] = websocket
            device["last_seen"] = utc_now()
            device["last_seen_ts"] = time.time()
        else:
            session["viewers"].add(websocket)

    try:
        if role == "viewer":
            current = await get_device(device_id)
            await websocket.send_json({
                "type": "viewer_ready",
                "device_id": device_id,
                "consent_granted": current.get("consent_granted", False),
                "screen_share_approved": current.get("screen_share_approved", False),
                "audio_approved": current.get("audio_approved", False),
            })
        else:
            await websocket.send_json({"type": "device_ready", "device_id": device_id})

        while True:
            raw = await websocket.receive_text()
            if len(raw.encode("utf-8")) > MAX_MESSAGE_SIZE:
                await websocket.send_json({"type": "error", "message": "Message too large"})
                continue
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "message": "Invalid JSON"})
                continue

            if role == "viewer":
                await websocket.send_json({
                    "type": "error",
                    "message": "Viewer connection is receive-only."
                })
                continue

            error = validate_payload(payload)
            if error:
                await websocket.send_json({"type": "error", "message": error})
                continue

            async with data_lock:
                current = devices.get(device_id)
                if current is None:
                    break
                current["last_seen"] = utc_now()
                current["last_seen_ts"] = time.time()
                approved = channel_is_approved(current, payload)

            if not approved:
                await websocket.send_json({
                    "type": "blocked",
                    "message": "This channel has no active device-side consent."
                })
                continue

            await broadcast(device_id, {
                "type": "device_message",
                "device_id": device_id,
                "payload": payload,
                "time": utc_now(),
            })

    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        async with data_lock:
            session = sessions.get(device_id)
            if session:
                if role == "device" and session.get("device") is websocket:
                    session["device"] = None
                elif role == "viewer":
                    session["viewers"].discard(websocket)


@app.get("/viewer", response_class=HTMLResponse)
async def viewer_page(request: Request):
    # Viewer is now private; the main dashboard is the preferred entry point.
    if not verify_admin_cookie(request.cookies.get(COOKIE_NAME)):
        return HTMLResponse(LOGIN_HTML, status_code=401)
    return HTMLResponse(
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>NEX Viewer</title></head><body style='background:#07111f;color:white;"
        "font-family:Arial;padding:24px'><h2>Use the Admin dashboard</h2>"
        "<p>Open <a style='color:#24d9ff' href='/admin'>/admin</a> and select a device.</p>"
        "</body></html>"
    )