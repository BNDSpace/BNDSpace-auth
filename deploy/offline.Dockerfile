FROM golang:1.27.4 AS build
WORKDIR /app
COPY --from=go_vendor / vendor/
COPY . .
ENV CGO_ENABLED=0 GOFLAGS=-mod=vendor
RUN --mount=type=cache,target=/root/.cache/go-build go build -o /out/bndspace-auth ./cmd/bndspace-auth
FROM build AS test
RUN --mount=type=cache,target=/root/.cache/go-build go test ./internal/i18n && go test -c -o /out/auth.test ./internal/auth
ENTRYPOINT ["/out/auth.test","-test.v"]
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/bndspace-auth /bndspace-auth
ENTRYPOINT ["/bndspace-auth"]
