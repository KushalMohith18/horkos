FROM python:3.11-slim
WORKDIR /app
COPY admin/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY common/ common/
COPY gateway/__init__.py gateway/model.py gateway/
COPY admin/ admin/
COPY writer/ writer/
RUN useradd --system --uid 10001 horkos && mkdir /data && chown horkos /data
USER horkos
CMD ["python", "-m", "writer"]
