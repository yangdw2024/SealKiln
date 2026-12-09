FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN pip install --no-cache-dir pillow python-docx httpx openpyxl pdfplumber pypdf

COPY delivery_gateway/watermark.py /app/delivery_gateway/watermark.py
COPY sandbox/ /app/sandbox/
RUN touch /app/delivery_gateway/__init__.py && chmod -R a+rX,a-w /app

USER 65534:65534
ENTRYPOINT ["python", "-I", "/app/sandbox/entrypoint.py"]
