# NEX Mobile Control Backend

Minimal FastAPI starter for Railway deployment.

## Endpoints
- `GET /` service status
- `GET /health` health check
- `WS /ws` WebSocket echo test

## Run locally
```bash
python -m pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```
