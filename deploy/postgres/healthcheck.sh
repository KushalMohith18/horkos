#!/bin/sh
# Container healthcheck, run as the postgres OS user (peer auth). Healthy only when this node answers and all three service logins exist.
set -eu
pg_isready -q -d horkos
n=$(psql -tA -d horkos -c "SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname IN ('horkos_gateway','horkos_record_writer','horkos_admin')")
[ "$n" = 3 ]
