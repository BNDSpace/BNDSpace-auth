ARG DEPS=online
FROM golang:1.27.4 AS base
WORKDIR /app

FROM base AS online
COPY go.mod go.sum ./
ARG GODEBUG
RUN go mod download

FROM base AS offline
COPY --from=go_vendor / vendor/
ENV GOFLAGS=-mod=vendor GOPROXY=off

FROM ${DEPS} AS build
COPY . .
ENV CGO_ENABLED=0
RUN --mount=type=cache,target=/root/.cache/go-build go build -trimpath -o /out/bndspace-auth ./cmd/bndspace-auth

FROM build AS test
# Compile once, then run every suite with the Compose runtime environment.
RUN --mount=type=cache,target=/root/.cache/go-build mkdir -p /out/tests && go test -c -o /out/tests/ ./...
ENTRYPOINT ["sh", "-ec", "for suite in /out/tests/*.test; do \"$suite\" -test.v; done"]

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/bndspace-auth /bndspace-auth
ENTRYPOINT ["/bndspace-auth"]
