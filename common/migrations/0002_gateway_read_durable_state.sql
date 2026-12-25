-- The gateway reads revocations and locks to rebuild Redis after a loss (#32). schema.sql covers a new database.
GRANT SELECT ON revocations TO horkos_gateway;
GRANT SELECT ON locks TO horkos_gateway;
