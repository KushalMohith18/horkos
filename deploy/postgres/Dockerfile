# PostgreSQL node: the official server image plus Patroni, which elects the primary through etcd and fences the old one.
FROM postgres:17-alpine
RUN apk add --no-cache python3 py3-pip su-exec \
 && python3 -m venv /opt/patroni \
 && /opt/patroni/bin/pip install --no-cache-dir "patroni[etcd3]==4.0.4" psycopg2-binary==2.9.10
