# BNDSpace Auth

BNDSpace Auth provides single sign-on for students and staff. The Go service
manages accounts, the school roster, agreements, sign-in, and consent. Ory Hydra
handles OAuth 2.0 and OpenID Connect (OIDC) and issues tokens.

Connected applications identify each account by the issuer and subject pair
(`iss`, `sub`). They read current profile data from UserInfo and manage their own
roles and sessions.

## Run locally

Install Docker with Compose, Make, and OpenSSL. For a fresh installation, run
both commands from the repository root.

```sh
make up
make bootstrap-dev
```

[Sign in](http://localhost:8787/login) with the staff account you just created
and accept the agreements to access **Administration**. On subsequent starts,
run only `make up`.

## Documentation

| Guide | What you can do |
| --- | --- |
| [Local setup](docs/getting-started.md) | Create the first developer account, check test email, and build with cached Go modules. |
| [Accounts and access](docs/accounts.md) | Register students, invite staff, manage roles, and look up audit events. |
| [Student roster](docs/roster.md) | Correct a record or import a school-wide spreadsheet and resolve conflicts. |
| [OIDC integration](docs/oidc.md) | Register an application, choose scopes, and keep application sessions up to date. |
| [Operations](docs/operations.md) | Run the CLI, transfer developer access, troubleshoot client sync, and prepare for deployment. |
| [Architecture](docs/architecture.md) | Find the relevant Go package and trace a change through PostgreSQL and Hydra. |
| [Development](docs/development.md) | Run tests, update SQL queries and migrations, and edit the bilingual interface. |
