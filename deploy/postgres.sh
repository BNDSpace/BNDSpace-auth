#!/bin/sh
set -eu
export POSTGRES_PASSWORD=$(cat /run/secrets/postgres)
export AUTH_PW=$(cat /run/secrets/auth_password)
export OWNER_PW=$(cat /run/secrets/owner_password)
export HYDRA_PW=$(cat /run/secrets/hydra_password)
exec docker-entrypoint.sh postgres
