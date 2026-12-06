# CVE-validation agent stack (FastAPI + chat UI + Qdrant dashboard + ingest)
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONIOENCODING=utf-8

WORKDIR /app

# All python deps ship manylinux wheels; no compiler toolchain needed.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# data/ (kb.sqlite3, fastembed model cache) is expected as a mounted volume.
EXPOSE 8000 8501
CMD ["python", "-m", "uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8000"]
