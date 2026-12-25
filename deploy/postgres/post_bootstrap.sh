#!/bin/sh
# Runs once, on the first primary, after initdb. Uses the local socket as the postgres OS user (peer).
set -eu
# No standby exists yet, so a synchronous commit here would wait forever under synchronous_mode_strict.
export PGOPTIONS='-c synchronous_commit=local'
psql -q -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE horkos"
psql -q -v ON_ERROR_STOP=1 -d horkos -f /opt/horkos/schema.sql
touch /var/lib/postgresql/data/horkos_patroni_cluster  # marks the data directory as made by this cluster (patroni.sh checks it)
HORKOS_SECRET_DIR=/run/horkos POSTGRES_USER=postgres POSTGRES_DB=horkos sh /opt/horkos/pg_init.sh
