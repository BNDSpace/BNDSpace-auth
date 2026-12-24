# Connect an application with OpenID Connect

Use the [discovery document](http://localhost:8787/.well-known/openid-configuration)
to configure your OIDC client. The local issuer is `http://localhost:8787`.
Use the public endpoints advertised by the issuer for the entire flow.

## Register the client

Sign in with the `dev` role and open [Applications](http://localhost:8787/admin/clients).

1. Choose **Add application**. Enter a name and a client ID of 2–64 ASCII
   letters, digits, hyphens, or underscores.
2. Enter each exact redirect URI on its own line. Use HTTPS except for local
   HTTP redirects to `localhost`, `127.0.0.1`, or `[::1]`. Wildcards and
   fragments are invalid. Finish the callback on the same origin. Chromium
   blocks a sign-in that continues straight to a different one. Prefer
   `127.0.0.1` to `[::1]`: browsers cannot allow an IPv6 address in the policy
   that protects the sign-in form.
3. Choose the client type before saving. You cannot change it later.

   | Client type | Token endpoint authentication | Secret |
   | --- | --- | --- |
   | Public | `none` | No secret. Select **Public client**. |
   | Confidential | `client_secret_basic` | Store the secret when you save. The page displays it once. |

4. Select the [scopes](#userinfo-claims) the application needs. Leave **Enable
   application** selected, confirm, and save. If the client shows **sync pending**,
   follow the [sync recovery steps](operations.md#troubleshoot-client-sync).

## Sign in and identify the account

1. Start the Authorization Code flow with `response_type=code`, PKCE using
   `S256`, and a scope list that includes `openid`. Send `state` and `nonce`
   and keep the PKCE verifier for the exchange.
2. At the registered callback, validate `state`. Exchange the code at
   `/oauth2/token` with the original redirect URI, `code_verifier`, and the
   client's registered authentication method.
3. Validate the ID token signature, issuer, audience, expiry, and `nonce`.
4. Call `/userinfo` with the access token in the `Authorization: Bearer <access_token>`
   header. Require an exact match between the UserInfo `sub` and the ID token's
   `sub` before using any profile data.
5. Find or create the application account using **`(iss, sub)`** from the
   validated ID token. Usernames and email addresses can change. A person who
   deletes their account and registers again receives a new subject.

## UserInfo claims

UserInfo reads current account and profile data on each request. Each scope
controls its own fields. For example, `openid profile` gives you a subject and
username. Add `real_name` if the application needs the person's full name.

| Scope | Claims | Meaning |
| --- | --- | --- |
| `openid` | `sub` | Required for every sign-in. |
| `profile` | `nickname`, `preferred_username` | Both contain the username. |
| `real_name` | `name` | Full name from the student or staff profile. |
| `email` | `email`, `email_verified` | Returned when the account has an email address. |
| `identity` | `identity` | `student` or `staff`. |
| `enrollment` | `roster_status` | Students only. Values are `current` and `alumni`. |
| `education` | `grade`, `division` | Students only. Numeric grade and school division. |
| `student_id` | `student_id` | Students only. Keep the eight-digit string intact. |
| `offline_access` | None | Allows the client to request a refresh token. |

BNDSpace Auth keeps its administration roles private. Define application roles
and session policy in the connected application.

## Consent and session renewal

Trusted applications can skip approval for allowed profile scopes. To request
offline access for the first time, include `offline_access` and set
`prompt=consent`. Even trusted applications need explicit approval for offline
access. Expanding the set of offline scopes requires consent again.

After each refresh, replace the stored refresh token with the new one. If a
refresh fails with `429` or `503`, follow the [retry steps](operations.md#rate-limits).
**Recheck authorization at least once an hour.** For example, call UserInfo
with a valid access token and verify the subject again. Suspend actions that
require sign-in whenever you cannot confirm access.

Signing out of one device ends that BNDSpace Auth session. Signing out of all
devices also revokes tokens. Users can revoke an individual application's access
from [My account](http://localhost:8787/account). See
[how revocation works](architecture.md#revocation) for how the service handles
delays in Hydra.
