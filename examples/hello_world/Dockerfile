FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    HOST=0.0.0.0

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY examples/hello_world/app.py ./app.py

RUN pip install --no-cache-dir ".[google]" "uvicorn>=0.32"

EXPOSE 8080

CMD ["sh", "-c", "uvicorn app:create_app --factory --host 0.0.0.0 --port ${PORT:-8080}"]
