#!/bin/sh
# Runs once, on the first primary, after initdb. Uses the local socket as the postgres OS user (peer).
set -eu
psql -q -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE horkos"
psql -q -v ON_ERROR_STOP=1 -d horkos -f /opt/horkos/schema.sql
HORKOS_SECRET_DIR=/run/horkos POSTGRES_USER=postgres POSTGRES_DB=horkos sh /opt/horkos/pg_init.sh
