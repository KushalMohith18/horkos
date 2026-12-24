#!/bin/sh
# Gives the service roles their logins. Runs once, on an empty data directory, after schema.sql.
# May be sourced by the image entrypoint, so no shell options beyond -e.
set -e
# shortcut: the entrypoint runs this only on an empty data directory; later schema changes run via common/migrate.py, which compose does not call yet, wire it before the first post-launch schema change.
# Every password is checked before the database is touched, then all three logins are set in one transaction.
stmts="SET log_statement = 'none';
SET log_min_error_statement = 'panic';"
for pair in horkos_gateway:pg_gateway_password horkos_record_writer:pg_writer_password horkos_admin:pg_admin_password; do
  role=${pair%:*}
  pw=$(cat "${HORKOS_SECRET_DIR:-/run/horkos}/${pair#*:}")
  case $pw in ''|*[!A-Za-z0-9_-]*) echo "unusable password file for $role" >&2; exit 1 ;; esac
  stmts="$stmts
ALTER ROLE $role LOGIN PASSWORD '$pw';"
done
# The statements go in on stdin, never argv, and are kept out of the server log. -1 makes the three logins all or nothing.
printf '%s\n' "$stmts" | psql -q -1 -f - -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-horkos}"
