FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir cryptography==51.0.1
COPY common/ common/
CMD ["python", "-m", "common.init_secrets", "/secrets"]
