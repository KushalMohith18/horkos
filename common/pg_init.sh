#!/bin/sh
# Gives the service roles their logins. Runs once, on an empty data directory, after schema.sql.
# May be sourced by the image entrypoint, so no shell options beyond -e.
set -e
# shortcut: the entrypoint runs this only on an empty data directory; later schema changes run via common/migrate.py (compose service "migrate").
# Every password is read and checked before the database is touched, then all logins are set in one transaction.
# Company logins are <service role>_<company>, members of the service role, and mapped in db_logins: the database
# takes the company from the login, so a client cannot widen it. HORKOS_COMPANIES must match common/seed.py COMPANIES (default acme globex).
secret_dir=${HORKOS_SECRET_DIR:-/run/horkos}
stmts="SET log_statement = 'none';
SET log_min_error_statement = 'panic';"
add_login() { # login role company api_owner password_file
  pw=$(cat "$secret_dir/$5")
  case $pw in ''|*[!A-Za-z0-9_-]*) echo "unusable password file for $1" >&2; exit 1 ;; esac
  stmts="$stmts
DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$1') THEN CREATE ROLE $1 NOLOGIN; END IF; END \$\$;
GRANT $2 TO $1;
ALTER ROLE $1 LOGIN PASSWORD '$pw';
INSERT INTO db_logins (login, company, api_owner) VALUES ('$1', $3, $4)
  ON CONFLICT (login) DO UPDATE SET company = EXCLUDED.company, api_owner = EXCLUDED.api_owner;"
}
for pair in horkos_gateway:pg_gateway_password horkos_record_writer:pg_writer_password horkos_admin:pg_admin_password; do
  role=${pair%:*}
  pw=$(cat "$secret_dir/${pair#*:}")
  case $pw in ''|*[!A-Za-z0-9_-]*) echo "unusable password file for $role" >&2; exit 1 ;; esac
  stmts="$stmts
ALTER ROLE $role LOGIN PASSWORD '$pw';"
done
for company in ${HORKOS_COMPANIES:-acme globex}; do
  add_login "horkos_gateway_$company" horkos_gateway "'$company'" false "pg_horkos_gateway_${company}_password"
  add_login "horkos_record_writer_$company" horkos_record_writer "'$company'" false "pg_horkos_record_writer_${company}_password"
  add_login "horkos_admin_$company" horkos_admin "'$company'" false "pg_horkos_admin_${company}_password"
done
add_login horkos_admin_owner horkos_admin NULL true pg_horkos_admin_owner_password
# The statements go in on stdin, never argv, and are kept out of the server log. -1 makes all the logins all or nothing.
printf '%s\n' "$stmts" | psql -q -1 -f - -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-horkos}"
