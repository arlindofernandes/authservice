#!/bin/sh
set -eu

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${DB_USER:?DB_USER is required}"
: "${DB_PASSWORD:?DB_PASSWORD is required}"
: "${FLYWAY_USER:?FLYWAY_USER is required}"
: "${FLYWAY_PASSWORD:?FLYWAY_PASSWORD is required}"

for role in "$POSTGRES_USER" "$DB_USER" "$FLYWAY_USER"; do
    if [ "${#role}" -gt 63 ] || ! printf '%s' "$role" | LC_ALL=C grep -Eq '^[a-z_][a-z0-9_]*$'; then
        echo 'Database role names must be lowercase PostgreSQL identifiers of at most 63 characters.' >&2
        exit 1
    fi
done
if [ "$POSTGRES_USER" = "$DB_USER" ] || [ "$POSTGRES_USER" = "$FLYWAY_USER" ] || [ "$DB_USER" = "$FLYWAY_USER" ]; then
    echo 'Database administrator, runtime, and migration roles must be distinct.' >&2
    exit 1
fi
if [ "$POSTGRES_PASSWORD" = "$DB_PASSWORD" ] || [ "$POSTGRES_PASSWORD" = "$FLYWAY_PASSWORD" ] || [ "$DB_PASSWORD" = "$FLYWAY_PASSWORD" ]; then
    echo 'Database passwords must be distinct.' >&2
    exit 1
fi

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 --single-transaction <<'SQL'
\getenv database_name POSTGRES_DB
\getenv runtime_name DB_USER
\getenv runtime_password DB_PASSWORD
\getenv migrator_name FLYWAY_USER
\getenv migrator_password FLYWAY_PASSWORD
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', :'runtime_name', :'runtime_password') \gexec
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', :'migrator_name', :'migrator_password') \gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'database_name') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I, %I', :'database_name', :'runtime_name', :'migrator_name') \gexec
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
SELECT format('ALTER SCHEMA public OWNER TO %I', :'migrator_name') \gexec
SELECT format('CREATE SCHEMA auth_flyway AUTHORIZATION %I', :'migrator_name') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'runtime_name') \gexec
SQL
