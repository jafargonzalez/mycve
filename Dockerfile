# CVE-validation agent stack: FastAPI chat UI + hybrid Qdrant search + ingest
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONIOENCODING=utf-8 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# همهٔ وابستگی‌ها چرخ manylinux دارند؛ به کامپایلر نیاز نیست.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# داده‌ها (پایگاه دانش، مدل‌های embedding، مجموعهٔ رکوردها) از volume می‌آیند.
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "agent.app:app", "--host", "0.0.0.0", "--port", "8000"]