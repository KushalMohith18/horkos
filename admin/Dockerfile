FROM node:22-alpine AS ui
WORKDIR /ui
COPY dashboard/ ./
RUN npm install --no-audit --no-fund && npm run build

FROM python:3.11-slim
WORKDIR /app
COPY admin/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY common/ common/
COPY gateway/__init__.py gateway/model.py gateway/
COPY admin/ admin/
COPY specs/ specs/
COPY --from=ui /ui/dist dashboard/dist
RUN useradd --system --uid 10001 horkos && mkdir /data && chown horkos /data
USER horkos
CMD ["uvicorn", "admin.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header"]
