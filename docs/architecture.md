# Architecture

The HTTP server and operator CLI share one Go binary. At startup,
[main.go](../cmd/bndspace-auth/main.go) [parses the command](../cmd/bndspace-auth/cli.go)
before initializing its dependencies. [operator.go](../cmd/bndspace-auth/operator.go)
collects interactive input. [serve.go](../cmd/bndspace-auth/serve.go) starts
the HTTP server and the [application worker](../internal/app/app.go), which
retries revocations and client syncs and cleans up expired records.

## HTTP routing

[Caddy](../deploy/Caddyfile) is the public entry point. The Go service and
Hydra share a network namespace. Hydra Admin listens on loopback only.

| Public path | Handler | Responsibility |
| --- | --- | --- |
| `/.well-known/*`, `/oauth2/auth`, `/oauth2/revoke` | Hydra | Discovery, authorization requests, and token revocation. |
| `/login`, `/consent` | Go | Authenticate the user, check eligibility, and tell Hydra the decision. |
| `/oauth2/token` | Go → Hydra → Go | Check refresh eligibility, forward the exchange, and recheck the grant before returning new tokens. |
| `/userinfo` | Go | Ask Hydra to inspect the access token, check the current grant, and read live profile data. |
| Other paths | Go | Serve account and administration pages, forms, and embedded assets. |

Keep the token and UserInfo routes on the Go service in every deployment.
They enforce local changes to accounts, clients, and grants even when Hydra
still recognizes a token.

## Where to change behavior

| Area | Entry points |
| --- | --- |
| HTTP and rendering | [Routes and templates](../internal/web/http.go), [middleware](../internal/web/middleware.go), [public pages](../internal/web/public.go), [account](../internal/web/account.go), [OAuth](../internal/web/oauth.go), [administration](../internal/web/admin.go), [roster](../internal/web/roster.go) |
| Identity and permissions | [accounts](../internal/accounts/) resolves sessions, checks administrative access and agreement versions, and verifies the actor before writes. |
| Credentials and sessions | [auth](../internal/auth/) handles registration, sign-in, email codes, recovery, and account changes. |
| Administration | [admin](../internal/admin/) handles invitations, roles, account corrections, bans, resets, registration settings, and audit searches. |
| School records | [roster](../internal/roster/) matches students, parses spreadsheets, compares snapshots, and applies conflict decisions. |
| Application access | [oauth](../internal/oauth/) checks client settings, consent, token eligibility, and [UserInfo claims](oidc.md#userinfo-claims). |
| Hydra integration | [hydra](../internal/oauth/hydra/) calls Hydra. [revocation](../internal/oauth/revocation/) invalidates access locally and retries remote cleanup. |
| PostgreSQL | [store](../internal/store/) manages pgx transactions, queries, and [migrations](development.md#database-changes). |
| Errors and languages | [problem](../internal/problem/) maps errors to message keys. [i18n](../internal/i18n/) selects a locale and formats translations. |

In the Go account model, `Nickname` is the username and `RealName` is the
person's full name. `Privilege` controls administration, `Identity` distinguishes
students from staff, and `RosterStatus` records enrollment. The
[shared account query](../internal/store/directory.go) reads profile fields
and agreement status in a single snapshot for sessions, account lists, and
UserInfo.

## Trace a roster edit

When an administrator corrects a student's name, the write follows four steps.

1. The [HTTP handler](../internal/web/roster.go) parses the form, including
   the revision the administrator saw.
2. [Directory.Manage](../internal/accounts/change.go) acquires the
   [transaction lock](../internal/store/transaction.go), reloads the session,
   and checks that the actor still has management access.
3. [Roster.Edit](../internal/roster/roster.go) reads the current record and
   rejects a stale revision. It writes the profile and records audit events for
   the roster entry and any linked account whose details changed.
4. PostgreSQL commits all changes together. An error in any step rolls back
   the write. Use the transaction's `t.Q` for every query in an `accounts.Change`,
   including audit and revocation records.

## Client sync and concurrent requests

[ClientConfig](../internal/oauth/clients.go) contains editable registration
fields. The service owns the revision, sync state, and decision to issue a
secret. A save commits the configuration, revision, affected grant revocations,
and audit events together. The [sync code](../internal/oauth/client_sync.go)
then locks just that client's row while publishing the revision to Hydra.
Account and roster writes can continue.

[Login and consent](../internal/oauth/consent.go) release the global write
lock while waiting for Hydra. Before returning a successful redirect, they
recheck the session, client revision, and any relevant grant.
[Refresh requests](../internal/oauth/tokens.go) can run concurrently with a
shared lock on the client. Editing that client during refresh returns a
[retry message](operations.md#troubleshoot-client-sync).

## Revocation

A change that invalidates access queues the Hydra work in the same transaction
as the local change. The service removes the affected grant or rotates its
reference to preserve consent while invalidating outstanding codes and tokens.
After commit, the [revocation queue](../internal/oauth/revocation/queue.go)
contacts Hydra. Pending jobs block reuse of the affected authorization, and
the worker retries failed requests.
