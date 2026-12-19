import os
import json
import time
import hmac
import asyncio
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Header, HTTPException, Depends
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

app = FastAPI(title="NEX Mobile Control API", version="0.2.0")

API_KEY = os.getenv("API_KEY", "").strip()
ONLINE_TIMEOUT = 90
MAX_MESSAGE_SIZE = 5 * 1024 * 1024

devices = {}
sessions = {}
data_lock = asyncio.Lock()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def is_online(device):
    return time.time() - device.get("last_seen_ts", 0) <= ONLINE_TIMEOUT


def public_device(device):
    return {
        "device_id": device["device_id"],
        "name": device.get("name", "Android Device"),
        "model": device.get("model", ""),
        "registered_at": device.get("registered_at"),
        "last_seen": device.get("last_seen"),
        "online": is_online(device),
        "consent_granted": device.get("consent_granted", False),
        "screen_share_approved": device.get("screen_share_approved", False),
    }


def verify_api_key(value: Optional[str]):
    if not API_KEY:
        return True  # Development mode only.
    return bool(value) and hmac.compare_digest(value, API_KEY)


async def require_api_key(x_api_key: Optional[str] = Header(default=None)):
    if not verify_api_key(x_api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


async def websocket_auth(websocket: WebSocket):
    if not API_KEY:
        return True
    if verify_api_key(websocket.headers.get("x-api-key")):
        return True
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=10)
        if len(raw) > 4096:
            return False
        message = json.loads(raw)
        return message.get("type") == "auth" and verify_api_key(message.get("api_key"))
    except Exception:
        return False


class RegisterRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=128)
    name: str = Field(default="Android Device", max_length=100)
    model: str = Field(default="", max_length=100)


class HeartbeatRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=128)


class ConsentRequest(BaseModel):
    consent_granted: bool
    screen_share_approved: bool = False


@app.get("/")
async def home():
    return {
        "name": "NEX Mobile Control API",
        "version": "0.2.0",
        "status": "online",
        "time": utc_now(),
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "version": "0.2.0"}


# Keep the original echo endpoint for backwards compatibility.
@app.websocket("/ws")
async def websocket_echo(websocket: WebSocket):
    await websocket.accept()
    try:
        await websocket.send_json({"type": "connected"})
        while True:
            data = await websocket.receive_text()
            await websocket.send_json({"type": "echo", "data": data})
    except WebSocketDisconnect:
        pass


@app.post("/devices/register", dependencies=[Depends(require_api_key)])
async def register_device(data: RegisterRequest):
    now = time.time()
    async with data_lock:
        device = devices.get(data.device_id)
        if device is None:
            device = {
                "device_id": data.device_id,
                "registered_at": utc_now(),
                "consent_granted": False,
                "screen_share_approved": False,
            }
            devices[data.device_id] = device
        device.update({
            "name": data.name,
            "model": data.model,
            "last_seen": utc_now(),
            "last_seen_ts": now,
        })
        result = public_device(device)
    return {"success": True, "device": result}


@app.post("/devices/heartbeat", dependencies=[Depends(require_api_key)])
async def device_heartbeat(data: HeartbeatRequest):
    async with data_lock:
        device = devices.get(data.device_id)
        if device is None:
            raise HTTPException(status_code=404, detail="Device not registered")
        device["last_seen"] = utc_now()
        device["last_seen_ts"] = time.time()
        result = public_device(device)
    return {"success": True, "device": result}


@app.get("/devices", dependencies=[Depends(require_api_key)])
async def list_devices():
    async with data_lock:
        result = [public_device(device) for device in devices.values()]
    return {"success": True, "count": len(result), "devices": result}


async def broadcast(device_id: str, message: dict):
    session = sessions.get(device_id)
    if not session:
        return
    viewers = session["viewers"]
    disconnected = []
    for viewer in list(viewers):
        try:
            await viewer.send_json(message)
        except Exception:
            disconnected.append(viewer)
    for viewer in disconnected:
        viewers.discard(viewer)


@app.post("/devices/{device_id}/consent", dependencies=[Depends(require_api_key)])
async def update_consent(device_id: str, data: ConsentRequest):
    async with data_lock:
        device = devices.get(device_id)
        if device is None:
            raise HTTPException(status_code=404, detail="Device not registered")
        device["consent_granted"] = data.consent_granted
        device["screen_share_approved"] = (
            data.screen_share_approved if data.consent_granted else False
        )
        result = public_device(device)

    # Notify every tracked viewer so a waiting viewer can become ready
    # after consent is granted, and stop showing frames when approval is revoked.
    await broadcast(device_id, {
        "type": "consent_updated",
        "consent_granted": data.consent_granted,
        "screen_share_approved": data.screen_share_approved if data.consent_granted else False,
    })
    return {"success": True, "device": result}


@app.websocket("/ws/session/{device_id}")
async def device_session(websocket: WebSocket, device_id: str, role: str = "viewer"):
    if role not in ("device", "viewer"):
        await websocket.close(code=1008, reason="Invalid role")
        return

    await websocket.accept()
    if not await websocket_auth(websocket):
        await websocket.close(code=1008, reason="Authentication failed")
        return

    async with data_lock:
        device = devices.get(device_id)
        if device is None:
            await websocket.close(code=1008, reason="Device not registered")
            return

        session = sessions.setdefault(device_id, {"device": None, "viewers": set()})
        if role == "device":
            old_device = session["device"]
            if old_device is not None and old_device is not websocket:
                try:
                    await old_device.close(code=1000, reason="Device reconnected")
                except Exception:
                    pass
            session["device"] = websocket
            device["last_seen"] = utc_now()
            device["last_seen_ts"] = time.time()
        else:
            # Track viewers even while waiting for consent. They receive no
            # device payload until consent is granted; consent updates let
            # the viewer UI change state without reconnecting.
            session["viewers"].add(websocket)

    try:
        if role == "viewer":
            async with data_lock:
                current = devices.get(device_id, {})
                allowed = current.get("consent_granted", False)
            if not allowed:
                await websocket.send_json({
                    "type": "waiting_for_consent",
                    "message": "Device consent has not been granted.",
                })
            else:
                await websocket.send_json({"type": "viewer_ready", "device_id": device_id})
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
                    "message": "Viewer connection is receive-only.",
                })
                continue

            async with data_lock:
                current = devices.get(device_id)
                if current is None:
                    break
                current["last_seen"] = utc_now()
                current["last_seen_ts"] = time.time()
                consent = current.get("consent_granted", False)
                screen_approved = current.get("screen_share_approved", False)

            if not consent:
                await websocket.send_json({"type": "blocked", "message": "Consent is not granted."})
                continue

            if payload.get("type") == "frame":
                frame = payload.get("data")
                prefixes = (
                    "data:image/jpeg;base64,",
                    "data:image/png;base64,",
                    "data:image/webp;base64,",
                )
                if not screen_approved:
                    await websocket.send_json({"type": "blocked", "message": "Screen sharing is not approved."})
                    continue
                if not isinstance(frame, str) or not frame.startswith(prefixes):
                    await websocket.send_json({"type": "error", "message": "Unsupported frame format"})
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


VIEWER_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEX Live Viewer</title>
<style>
*{box-sizing:border-box}body{margin:0;padding:20px;background:#07111f;color:#eaf7ff;font-family:Arial,sans-serif}
main{max-width:850px;margin:auto}h2{color:#24d9ff}.panel{background:#101f31;padding:18px;border-radius:14px;margin:15px 0}
input,button{width:100%;padding:13px;margin:6px 0;border:0;border-radius:8px;font-size:15px}
input{background:#07111f;color:white;border:1px solid #24445d}button{background:#08bde8;color:#00131e;font-weight:bold}
#screen{width:100%;max-height:65vh;object-fit:contain;background:#02070d;border-radius:10px;display:none}
#messages{max-height:220px;overflow:auto;overflow-wrap:anywhere;white-space:pre-wrap;font-size:13px}
</style>
</head>
<body><main>
<h2>NEX Mobile Control — Viewer</h2>
<section class="panel">
<input id="deviceId" placeholder="Device ID">
<input id="apiKey" type="password" placeholder="API Key (if enabled)">
<button onclick="connectViewer()">Connect</button>
<button onclick="disconnectViewer()">Disconnect</button>
<p id="status">Not connected</p>
</section>
<section class="panel"><h3>Live Screen</h3><img id="screen" alt="Approved screen share"><p id="screenStatus">Waiting for an approved frame...</p></section>
<section class="panel"><h3>Live Messages</h3><div id="messages"></div></section>
</main>
<script>
let socket=null;
function logMessage(value){const box=document.getElementById("messages");box.textContent+=value+"\n";box.scrollTop=box.scrollHeight;}
function connectViewer(){
 const id=document.getElementById("deviceId").value.trim();
 const key=document.getElementById("apiKey").value;
 if(!id){alert("Enter Device ID");return;}
 disconnectViewer();
 const scheme=location.protocol==="https:"?"wss:":"ws:";
 const url=scheme+"//"+location.host+"/ws/session/"+encodeURIComponent(id)+"?role=viewer";
 socket=new WebSocket(url);
 socket.onopen=()=>{if(key){socket.send(JSON.stringify({type:"auth",api_key:key}));}document.getElementById("status").textContent="Connecting...";};
 socket.onmessage=(event)=>{
  let msg;try{msg=JSON.parse(event.data);}catch{return;}
  if(msg.type==="device_message"){
   const p=msg.payload||{};
   if(p.type==="frame"&&typeof p.data==="string"){
    const img=document.getElementById("screen");img.src=p.data;img.style.display="block";
    document.getElementById("screenStatus").textContent="Receiving approved screen frames";
   }else{logMessage(JSON.stringify(p));}
  }else{
   logMessage(JSON.stringify(msg));
   if(msg.type==="viewer_ready")document.getElementById("status").textContent="Connected: "+msg.device_id;
   if(msg.type==="consent_updated"&&msg.consent_granted){
    document.getElementById("status").textContent="Consent granted; waiting for approved frames";
    document.getElementById("screenStatus").textContent=msg.screen_share_approved?"Screen sharing approved; waiting for frame":"Screen sharing not approved";
   }
   if(msg.type==="waiting_for_consent"||msg.type==="consent_updated"){
    if(msg.consent_granted===false||msg.screen_share_approved===false){
     document.getElementById("screen").style.display="none";
     document.getElementById("screenStatus").textContent="Screen sharing is not approved";
    }
   }
  }
 };
 socket.onerror=()=>document.getElementById("status").textContent="Connection error";
 socket.onclose=()=>document.getElementById("status").textContent="Disconnected";
}
function disconnectViewer(){if(socket){socket.close();socket=null;}document.getElementById("screen").style.display="none";document.getElementById("screenStatus").textContent="Not connected";}
</script>
</body></html>
"""


@app.get("/viewer", response_class=HTMLResponse)
async def viewer_page():
    return HTMLResponse(VIEWER_HTML)
