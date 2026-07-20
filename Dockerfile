# Backend container for PatcyPay Assist (deploy target: Render, Fly, Railway, etc.)
FROM python:3.11-slim

WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./

EXPOSE 8000
# Seed the demo DB, then start the API. In production, set JWT_SECRET and ALLOWED_ORIGINS.
CMD ["sh", "-c", "python seed_local.py && uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
