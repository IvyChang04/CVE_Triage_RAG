# Cloud Run container for the FastAPI triage API.
FROM python:3.12-slim

WORKDIR /app

# Install deps first for layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App code only (data, web, tests, docs are not needed at runtime).
COPY app ./app

# Cloud Run injects PORT (default 8080). Shell form so ${PORT} expands.
ENV PORT=8080
EXPOSE 8080
CMD exec uvicorn app.api:app --host 0.0.0.0 --port ${PORT}
