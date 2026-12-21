#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
\getenv auth AUTH_PW
\getenv owner OWNER_PW
\getenv hydra HYDRA_PW
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L',r,p)
 FROM (VALUES ('auth_runtime',:'auth'),('auth_owner',:'owner'),('hydra_user',:'hydra')) AS credentials(r,p)
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname=r) \gexec
SELECT 'CREATE DATABASE bndspace_auth OWNER auth_owner'
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='bndspace_auth') \gexec
SELECT 'CREATE DATABASE hydra OWNER hydra_user'
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='hydra') \gexec
REVOKE ALL ON DATABASE bndspace_auth,hydra FROM PUBLIC;
GRANT CONNECT ON DATABASE bndspace_auth TO auth_runtime;
SQL
