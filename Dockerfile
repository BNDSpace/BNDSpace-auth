FROM golang:1.27.4 AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/bndspace-auth ./cmd/bndspace-auth
FROM build AS test
ENTRYPOINT ["go","test","-count=1","-v","./..."]
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/bndspace-auth /bndspace-auth
ENTRYPOINT ["/bndspace-auth"]
