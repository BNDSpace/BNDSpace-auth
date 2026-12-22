# Development

Start with [local setup](getting-started.md) to run the service or use the
[package guide](architecture.md#where-to-change-behavior) to locate the code
for a change. Run the commands below from the repository root.

## Run checks

[CI](../.github/workflows/ci.yml) runs on pull requests targeting `main` and
pushes to `main`. The checks report failures without blocking merges. You can
also run the workflow manually from GitHub Actions.

Use the Go version in [go.mod](../go.mod) to run the same checks locally.
`gofmt -l` should print no filenames.

```sh
gofmt -l .
go mod tidy -diff
go vet ./...
go test -race ./...
sqlc diff
```

Unit tests live alongside their packages. They cover roster formats,
credentials, consent, UserInfo fields, and translations. To include the
[cross-package integration tests](../internal/integration/), use Compose.

```sh
make test
make test-down
```

The [test configuration](../deploy/test.yaml) uses the separate
`bndspace-auth-test` project with PostgreSQL, Redis, Hydra, and Mailpit. Each
database fixture creates a temporary schema, migrates it as the owner, and
exercises the service with the restricted runtime role. Test mail stays in
Mailpit. If Docker cannot download Go modules, use
[the cached build](getting-started.md#build-with-cached-go-modules) with
`make LOCAL_DEPS=1 test`.

## Database changes

The [initial migration](../internal/store/migrations/00001_auth.sql) sets up
a fresh database, including client sync state and the audit reference function.
Add migrations under [internal/store/migrations](../internal/store/migrations/).
The `bndspace-auth migrate` command runs the embedded migrations with the
owner role. Compose runs it before starting the service. Hydra has its own
database and migration container.

Write named queries in the [SQL files](../internal/store/sql/) grouped by
feature. For example, the `ListRoster` query in [roster.sql](../internal/store/sql/roster.sql)
generates a Go method that takes typed filters. After changing SQL, use
**sqlc v1.31.1** with the repository's [sqlc configuration](../sqlc.yaml).

```sh
sqlc generate
sqlc diff
```

Review and commit the generated Go files alongside the SQL. Keep the shared
profile joins and agreement checks in [directory.go](../internal/store/directory.go)
consistent across session, account, and UserInfo queries.

## Interface and assets

Go embeds the [templates](../internal/web/templates/) and
[static files](../internal/web/static/) in the binary. Rebuild with `make up`
to see changes in the development stack.

- Edit [style.css](../internal/web/static/style.css) for shared colors,
  navigation, and forms. Edit [pages.css](../internal/web/static/pages.css)
  for page layouts.
- The header switches between light, dark, and system themes.
  [theme.js](../internal/web/static/theme.js) stores the preference under
  `bnd_theme` in `localStorage`. The main site uses the same key. Different
  origins keep independent preferences.
- The logos come from BNDSphere's `frontend/public` directory. Keep the
  [original license](../internal/web/BNDSpace-LICENSE) with them. The
  [icon sprite](../internal/web/static/icons.svg) uses Tabler Icons 3.46.0,
  matching the main site, and includes its MIT notice.

## Translations and agreements

Update both the [English](../internal/i18n/en.json) and
[Simplified Chinese](../internal/i18n/zh-CN.json) catalogs. Keep formatting
arguments in the same order. Use `tr` in templates and pass translated strings
to scripts through the page, as in [layout.html](../internal/web/templates/layout.html).

The language selected in the header takes priority over `Accept-Language`.
The fallback is `zh-CN`. This selection covers pages, web errors, email,
scope descriptions, and roster comparisons. Logs, CLI prompts, and command
errors use English. Emails sent by `invite-dev` use the process's `LANG`.

Keep protocol scopes, school grade labels, audit action names, and database
enum values unchanged across languages. For example, the API returns
`current` and `alumni` for enrollment in either locale.

The privacy policy and terms of use are development drafts. Review both
translations and version identifiers before release. To require renewed
acceptance, update `PrivacyVersion` or `TermsVersion` in
[agreements.go](../internal/accounts/agreements.go) for the document that changed.
