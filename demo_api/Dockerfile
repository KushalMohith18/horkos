FROM python:3.11-slim
WORKDIR /app
COPY demo_api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY common/ common/
COPY demo_api/ demo_api/
RUN useradd --system --uid 10001 horkos
USER horkos
CMD ["uvicorn", "demo_api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header"]
