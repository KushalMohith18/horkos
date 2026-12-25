#!/bin/sh
# Runs once, on the first primary, after initdb. Uses the local socket as the postgres OS user (peer).
set -eu
psql -q -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE horkos"
psql -q -v ON_ERROR_STOP=1 -d horkos -f /opt/horkos/schema.sql
touch /var/lib/postgresql/data/horkos_patroni_cluster  # marks the data directory as made by this cluster (patroni.sh checks it)
HORKOS_SECRET_DIR=/run/horkos POSTGRES_USER=postgres POSTGRES_DB=horkos sh /opt/horkos/pg_init.sh
