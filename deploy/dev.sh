#!/bin/sh
set -eu
umask 077
mkdir -p .secrets
for key in postgres auth_password owner_password hydra_password system cookie app; do
  if [ ! -s ".secrets/$key" ]; then openssl rand -hex 32 > ".secrets/$key"; fi
done
cat > .secrets/hydra.yml <<EOF
dsn: postgres://hydra_user:$(cat .secrets/hydra_password)@postgres:5432/hydra?sslmode=disable
secrets:
  system: ["$(cat .secrets/system)"]
  cookie: ["$(cat .secrets/cookie)"]
serve:
  admin:
    host: 127.0.0.1
urls:
  self:
    issuer: http://localhost:8787
  login: http://localhost:8787/login
  consent: http://localhost:8787/consent
  error: http://localhost:8787/oauth-error
oauth2:
  pkce:
    enforced: true
    enforced_for_public_clients: true
ttl:
  access_token: 1h
  id_token: 1h
  refresh_token: 720h
webfinger:
  oidc_discovery:
    userinfo_url: http://localhost:8787/userinfo
    supported_scope: [openid, profile, email, offline_access, identity, enrollment, education, student_id, real_name]
EOF
if [ ! -f .env.bndspace-auth ]; then cp .env.example .env.bndspace-auth; fi
chmod 600 .env.bndspace-auth
printf 'LOCAL_UID=%s\nLOCAL_GID=%s\n' "$(id -u)" "$(id -g)" > .secrets/compose.env
