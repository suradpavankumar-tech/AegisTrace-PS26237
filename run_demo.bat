@echo off
set AEGISTTRACE_DEMO_MODE=1
python -m uvicorn app.server:app --host 127.0.0.1 --port 8000
