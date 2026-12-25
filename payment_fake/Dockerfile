FROM python:3.11-slim
WORKDIR /app
COPY payment_fake/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY common/ common/
COPY payment_fake/ payment_fake/
RUN useradd --system --uid 10001 horkos
USER horkos
CMD ["uvicorn", "payment_fake.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header", "--ssl-keyfile", "/run/horkos/tls_key.pem", "--ssl-certfile", "/run/horkos/tls_cert.pem"]
