# Operate BNDSpace Auth

The [local stack](getting-started.md) runs the HTTP service and the operator
CLI from the same binary. The `make` targets for account operations run
interactively inside the running `auth` container. The binary can also run
directly with the dependencies for the selected command.

## Command reference

Running `bndspace-auth` without arguments is equivalent to `bndspace-auth serve`.
Help works without environment variables or a database connection.

```sh
bndspace-auth --help
bndspace-auth grant-dev --help
bndspace-auth help grant-dev
```

| Command | Purpose | Dependencies when run directly |
| --- | --- | --- |
| `help` | List commands or describe one command. | None. |
| `migrate` | Apply pending migrations. | PostgreSQL with the migration role (`auth_owner`). |
| `bootstrap-dev` | Create the first staff developer in an empty account directory. | PostgreSQL with the runtime role (`auth_runtime`). |
| `grant-dev` | Promote an existing account by subject. | PostgreSQL with the runtime role. |
| `revoke-dev` | Return a developer to the `user` role. | PostgreSQL with the runtime role. |
| `invite-dev` | Email a developer invitation. | PostgreSQL with the runtime role, `ORIGIN`, `SMTP_ADDR`, `SMTP_FROM`, and SMTP credentials if needed. |
| `serve` | Run the HTTP server and background worker. | Runtime PostgreSQL access, Redis, Hydra, the application secret, origin, and mail settings. |

The CLI prompts for operator input. It exits with `0` on success or help, `1`
on execution failure, and `2` for unknown commands or extra arguments. It
rejects invalid arguments before connecting to PostgreSQL.

See [configuration loading](../internal/app/config.go) and the
[Compose environment](../compose.yaml) for the service settings. Use
`DATABASE_URL` or PostgreSQL connection variables. The service accepts
`PGPASSWORD_FILE` and `APP_SECRET_FILE` for file-based secrets.

## Transfer developer access

1. For an existing account, run `make grant-dev` and enter the operator ID and
   target account's `sub`. For a new account, run `make invite-dev` and choose
   `student` or `staff`. An invited student must match a current roster record.
2. Have the successor complete registration if needed, sign in, accept the
   agreements, and check access to **Applications**. Pending invitations do
   not count toward the requirement to keep a developer available.
3. Run `make revoke-dev` with the outgoing developer's `sub`. The account
   becomes a `user`. Verify the change in the [audit log](accounts.md#find-an-audit-event).

## Rate limits

| Limit | Default per minute | Applies to |
| --- | --- | --- |
| Address | 3000. Set `IP_RATE_LIMIT`, or `0` to turn it off. | Pages and forms. `/oauth2/token` and `/userinfo` have a separate count of the same size, which keeps only calls answered with `400`, `401`, or an application or user limit. |
| Application | 6000 | `/userinfo` calls and refreshes with a valid token of one client. |
| User in an application | 120 | The same calls for one account. |
| Whole site | 12000 | Requests that reach the service and pass the address limit. |

The site-wide count excludes static files, health checks, and the
[routes Caddy sends directly to Hydra](architecture.md#http-routing). A call
refused by the application or user limit is refunded to it.

A school often shares one public address, so keep the address limit well above
the number of requests in a busy minute. One sign-in uses about four.

`/userinfo` and `/oauth2/token` answer `429` at a limit and `503` during an
outage, both with the error `temporarily_unavailable`. Applications should keep
the session and retry later. For `/oauth2/token`, the response shows whether the
code or refresh token is still good:

| Response | State | What the application should do |
| --- | --- | --- |
| `429`, or `503` without `error_description` | Not used. | Retry later with the same code or token. |
| `503` with the `error_description` `The code or refresh token may already have been used.` | Unknown. Hydra may have replaced the token, and the service withholds the new one because it could not finish the checks. | Retry later with the same refresh token. If the answer is `invalid_grant`, the token no longer works, so start a new sign-in. For a code, start a new sign-in right away. |
| No response, such as a timeout | Unknown. | Same as above. |

### Where to set the options

| Option | Read by | Where to set it |
| --- | --- | --- |
| `IP_RATE_LIMIT` | The service | `.env.bndspace-auth` |
| `TRUSTED_PROXIES` | Compose, which passes it to Caddy | The shell that runs `make up`. Compose does not read it from `.env.bndspace-auth`. |

If another proxy or a CDN sits in front of Caddy, set `TRUSTED_PROXIES` to its
addresses, separated by spaces. Otherwise every visitor behind it counts as one
address. Caddy overwrites `X-Real-IP`, and the service reads only that header.

```sh
TRUSTED_PROXIES="192.0.2.10/32 198.51.100.0/24" make up
```

## Troubleshoot client sync

A **sync pending** client cannot sign in, request consent, exchange or refresh
tokens, or read UserInfo. Disabling a client or withdrawing scopes takes effect
as soon as the local change commits.

| Situation | Next step |
| --- | --- |
| A save reports that the client is busy | Retry after the current sync or token refresh finishes. Other clients can still be edited. |
| A public client or an update without a new secret is pending | The worker retries with backoff starting at the time of failure. To retry immediately, save the client again in [Applications](http://localhost:8787/admin/clients). |
| Confidential client creation or secret rotation failed | A developer must save again and collect the new secret. The worker never issues secrets, and the local database never stores them. |
| Hydra has lost an existing confidential registration | Automatic retries stop. A developer must save again to register the client and obtain a new secret. |
| The initial creation response was lost | Check Hydra availability and the registration ID. The service resumes an existing registration only when Hydra's `metadata.registration_id` matches the local record. |

For a secret rotation, match `client.rotate.request` with `client.rotate` by
client revision in the audit log. **Success** requires both Hydra's confirmation
and a local commit. **Unconfirmed** means Hydra may have applied the change
without returning confirmation.

## Before production

The supplied stack uses Hydra v26.2.0 in development mode. Prepare a separate
production deployment.

- Configure the shared orchestration environment, HTTPS, the public issuer and
  origin, real SMTP delivery, and monitoring. Preserve the [routing rules](architecture.md#http-routing)
  for token exchange and UserInfo. Keep Hydra's ports private.
- Use [database initialization](../deploy/init-db.sh) as a reference for the
  separate migration, runtime, and Hydra roles. Back up both `bndspace_auth`
  and `hydra` with their corresponding keys. Test restoring them together.
- Review the roster source, retention period, notices, and correction process
  for unregistered students, children under 14, and former students. Approve
  both language versions of the [agreements](development.md#translations-and-agreements)
  and their version identifiers before launch.
- Load-test in-memory previews and serialized writes at school scale. A roster
  preview lives only in the process that created it.
- Implement BNDSphere's [OIDC integration and session checks](oidc.md) in the
  application repository.
