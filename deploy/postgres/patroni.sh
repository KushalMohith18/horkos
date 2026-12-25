#!/bin/sh
# Entry point of a PostgreSQL node (PG_NODE is postgres or postgres_standby). Either node can become primary.
# Patroni keeps one primary through the etcd leader key. A node that loses the key demotes itself (fencing) and
# rejoins as a standby with pg_rewind, so an old primary cannot keep accepting writes.
set -eu
secrets=/run/horkos
node=${PG_NODE:?PG_NODE must name this node}
case $node in postgres|postgres_standby) ;; *) echo "unknown PG_NODE" >&2; exit 1 ;; esac
for f in postgres_password pg_replicator_password patroni_api_password; do
  case $(cat "$secrets/$f") in ''|*[!A-Za-z0-9_-]*) echo "unusable secret $f" >&2; exit 1 ;; esac
done
sup=$(cat "$secrets/postgres_password")
rep=$(cat "$secrets/pg_replicator_password")
api=$(cat "$secrets/patroni_api_password")
# Patroni refuses to run as root, and PostgreSQL refuses a key with the wrong owner or mode: copy the key to a postgres-owned 0600 file.
install -d -o postgres -g postgres -m 700 /run/pgtls
install -o postgres -g postgres -m 600 "$secrets/tls_key.pem" /run/pgtls/tls_key.pem
install -o postgres -g postgres -m 600 "$secrets/etcd_client_key.pem" /run/pgtls/etcd_client_key.pem
install -d -o postgres -g postgres -m 700 /var/lib/postgresql/data
# A data directory without the cluster marker was made by the old single-node image: it has no replicator role and
# post_bootstrap never ran. Refuse to start it; deploy/postgres/README.md has the migration.
if [ -f /var/lib/postgresql/data/PG_VERSION ] && [ ! -f /var/lib/postgresql/data/horkos_patroni_cluster ]; then
  echo "postgres_data predates the Patroni cluster: follow deploy/postgres/README.md before starting" >&2
  exit 1
fi
umask 077
cfg=/run/pgtls/patroni.yml
# Passwords go only into this owner-only file, never into the environment or the log.
cat > "$cfg" <<YAML
scope: horkos
name: $node
restapi:
  listen: 0.0.0.0:8008
  connect_address: $node:8008
  # Unsafe endpoints (switchover, failover, config changes, restart) need this login; other containers on the network do not have it.
  authentication: {username: patroni, password: "$api"}
etcd3:
  hosts: etcd1:2379,etcd2:2379,etcd3:2379
  # The coordinator accepts only clients with a certificate from our CA (etcd --client-cert-auth).
  protocol: https
  cacert: /run/horkos/ca_cert.pem
  cert: /run/horkos/etcd_client_cert.pem
  key: /run/pgtls/etcd_client_key.pem
bootstrap:
  dcs:
    ttl: 30
    loop_wait: 10
    retry_timeout: 10
    maximum_lag_on_failover: 0
    # Synchronous: a commit returns only after the standby has it, and writes stop when no standby is in sync,
    # so a failover cannot lose a committed row.
    synchronous_mode: true
    synchronous_mode_strict: true
    postgresql:
      use_pg_rewind: true
      parameters:
        synchronous_commit: "on"
        synchronous_standby_names: "*"  # initial value; Patroni sets it from the members it sees
        ssl: "on"
        ssl_cert_file: /run/horkos/tls_cert.pem
        ssl_key_file: /run/pgtls/tls_key.pem
  initdb:
    - encoding: UTF8
    - data-checksums
  pg_hba:
    - local all postgres peer
    - hostssl replication replicator all scram-sha-256
    - hostssl all all all scram-sha-256
  post_bootstrap: sh /deploy/postgres/post_bootstrap.sh
postgresql:
  listen: 0.0.0.0:5432
  connect_address: $node:5432
  # Fast checkpoint: a spread checkpoint made the replica's initial copy outlast the health check window.
  basebackup: [{checkpoint: fast}]
  data_dir: /var/lib/postgresql/data
  bin_dir: /usr/local/bin
  pgpass: /run/pgtls/pgpass
  authentication:
    superuser: {username: postgres, password: "$sup"}
    replication: {username: replicator, password: "$rep"}
    rewind: {username: postgres, password: "$sup"}
YAML
chown postgres:postgres "$cfg"
exec su-exec postgres /opt/patroni/bin/patroni "$cfg"
