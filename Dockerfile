FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV AEGISTTRACE_DEMO_MODE=1
ENV AEGISTTRACE_VAULT_PASSWORD=AegisTrace-DEMO-ONLY

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/state /app/work /app/outputs

EXPOSE 8080

CMD ["python", "-m", "uvicorn", "app.server:app", "--host", "0.0.0.0", "--port", "8080"]
