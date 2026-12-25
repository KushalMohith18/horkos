# PostgreSQL cluster (Patroni)

Two PostgreSQL nodes (`postgres`, `postgres_standby`) under Patroni, coordinated by three etcd members on the
`pgcluster` network. Clients reach the primary through `PGHOST=postgres,postgres_standby` with `target_session_attrs=read-write`.

## Network and API access

- etcd is on `pgcluster` only. Gateway, demo_api, admin, record_writer and migrate are not on that network.
- The Patroni REST API (8008) answers every container on `internal`, but unsafe endpoints (switchover, failover,
  config changes, restart) need the `patroni_api_password` basic-auth login.
- etcd requires TLS with client certificates (`--client-cert-auth`) on port 2379 and peer certificates on 2380, signed by the internal CA. It is also reachable only on `pgcluster`. etcd username/password auth is not enabled (follow-up).

## Existing `postgres_data` volume (single-node stack)

A volume made by the old single-node image has no replicator role and `post_bootstrap` never ran. `patroni.sh` refuses to
start it and prints this file's path. Migrate by dump and restore, with the old stack still running:

1. Stop the writers: `docker compose stop gateway record_writer admin demo_api`.
2. Dump the database with the old image, to a file outside the repository:
   `docker compose exec -T postgres pg_dump -U postgres -Fc -d horkos > <backup-outside-repo>.dump`
3. Check the dump is non-empty and readable, then stop the stack: `docker compose down`.
4. Remove the old volume only after step 3 succeeds: `docker volume rm horkos_postgres_data`.
5. Start the cluster: `docker compose up -d postgres postgres_standby etcd1 etcd2 etcd3`, and wait until both nodes are healthy.
6. Restore on the primary: `docker compose exec -T postgres su-exec postgres pg_restore --clean --if-exists --no-owner -d horkos < <backup-outside-repo>.dump`
7. Start the rest: `docker compose up -d`.

This path has not been run against a live stack yet. Run it on a copy first.

## Failed first start

`patroni.sh` also refuses a volume that has `PG_VERSION` but no `horkos_patroni_cluster` marker. That marker is written by
`post_bootstrap.sh` after the first primary is created, so a node that stopped between `initdb` and `post_bootstrap` is in
this state. Remove that node's volume and start again; it holds no committed data.
