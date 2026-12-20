FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SBOM_STUDIO_DATA=/app/.studio-data \
    SBOM_STUDIO_HOST=0.0.0.0 \
    SBOM_STUDIO_PORT=8765

WORKDIR /app

COPY pyproject.toml README.md ./
COPY studio/requirements.txt ./studio/requirements.txt
RUN pip install --no-cache-dir -r studio/requirements.txt

COPY sbom_recovery ./sbom_recovery
COPY studio ./studio
COPY ui ./ui
COPY pilot/results ./pilot/results

RUN pip install --no-cache-dir --no-deps --no-build-isolation .

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/v1/config', timeout=3)" || exit 1

CMD ["python", "-m", "studio", "--host", "0.0.0.0", "--port", "8765"]
