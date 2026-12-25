FROM python:3.11-slim
WORKDIR /app
COPY gateway/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY common/ common/
COPY gateway/ gateway/
RUN useradd --system --uid 10001 horkos
USER horkos
CMD ["uvicorn", "gateway.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header", "--workers", "4", "--timeout-keep-alive", "75", "--ssl-keyfile", "/run/horkos/tls_key.pem", "--ssl-certfile", "/run/horkos/tls_cert.pem"]
