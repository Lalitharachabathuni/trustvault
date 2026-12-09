FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --create-home vault
COPY trustvault ./trustvault
COPY alembic.ini .
COPY migrations ./migrations

USER vault
EXPOSE 8000
CMD ["sh", "-c", "exec uvicorn trustvault.asgi:app --host 0.0.0.0 --port ${PORT:-8000}"]
