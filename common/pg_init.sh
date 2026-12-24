#!/bin/sh
# Gives the service roles their logins. Runs once, on an empty data directory, after schema.sql.
# May be sourced by the image entrypoint, so no shell options beyond -e.
set -e
for pair in horkos_gateway:pg_gateway_password horkos_record_writer:pg_writer_password horkos_admin:pg_admin_password; do
  role=${pair%:*}
  pw=$(cat "${HORKOS_SECRET_DIR:-/run/horkos}/${pair#*:}")
  case $pw in ''|*[!A-Za-z0-9_-]*) echo "unusable password file for $role" >&2; exit 1 ;; esac
  # The password goes in on stdin, never argv, and the statement is kept out of the server log.
  psql -q -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-horkos}" <<SQL
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
ALTER ROLE $role LOGIN PASSWORD '$pw';
SQL
done
