# Run BNDSpace Auth locally

Install Docker with Compose, Make, and OpenSSL. Run all commands from the
repository root. The [Compose stack](../compose.yaml) uses ports 8787 for the
site and 8788 for the Mailpit inbox.

## Start the stack

```sh
make up
```

The first run generates development keys in `.secrets/` and copies the
[SMTP defaults](../.env.example) to `.env.bndspace-auth` with mode `0600`.
[Setup](../deploy/dev.sh) reuses existing keys. Keep them with the PostgreSQL
volume so the services can still connect after a restart.

Use **`http://localhost:8787`** consistently. The form origin, cookies, and OIDC
issuer depend on it. Sign-in, registration, password recovery, and verification
code requests use a same-origin web worker to solve an ALTCHA challenge. Your
browser needs JavaScript and Web Crypto enabled.

## Create the first account

Run this once, while the account directory is empty.

```sh
make bootstrap-dev
```

1. Enter your operator ID, username, full name, email address, and password.
   The terminal hides the password. There are no default credentials. See the
   [username and password rules](accounts.md#sign-in-rules) before choosing them.
2. Open [Sign in](http://localhost:8787/login) and enter the new credentials.
3. Confirm that you are at least 14 and accept the privacy policy and terms of
   use. You should now see [Administration](http://localhost:8787/admin) as a
   staff member with the `dev` role.

## Try a workflow

- **Register a student.** Add a test student to the [Student roster](http://localhost:8787/admin/roster).
  In a private browser window, open [Student registration](http://localhost:8787/register)
  and enter the same student ID and full name. Use [Mailpit](http://localhost:8788)
  to retrieve the verification code. For bulk imports, read the [roster guide](roster.md) first.
- **Invite a staff member.** Send an invitation from [Invitations](http://localhost:8787/admin/invites).
  The default SMTP settings deliver messages only to Mailpit. Open the invitation
  link in a separate browser session to complete registration.
- **Connect an application.** Register its redirect URIs and allowed scopes in
  [Applications](http://localhost:8787/admin/clients). Follow the
  [OIDC guide](oidc.md) to complete sign-in and read UserInfo.

Run `make down` to stop the stack and keep the database. Use `make up` to restart it.

## Build with cached Go modules

The [Dockerfile](../Dockerfile) defaults to the `online` stage, which downloads
modules during the build. If Docker cannot reach the Go module proxy, use Go
1.27.4 on the host to populate the module cache while connected.

```sh
go mod download
```

Once the modules and Docker images are cached, run either command as needed.

```sh
make LOCAL_DEPS=1 up
make LOCAL_DEPS=1 test
```

The [Compose override](../deploy/offline.yaml) sets `DEPS=offline` and supplies
a temporary vendor directory as a build context. Make regenerates this directory
at `../.scratch/auth-deps` by default. Set `VENDOR_DIR` to use a different scratch
directory. Both dependency sources share the same build, test, and non-root
runtime stages.
