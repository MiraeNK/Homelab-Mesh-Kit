FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
CMD ["uvicorn", "app:app", "--host", "127.0.0.1", "--port", "9001", "--proxy-headers", "--forwarded-allow-ips=127.0.0.1"]
