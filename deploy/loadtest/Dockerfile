# syntax=docker/dockerfile:1
# The load test image (docs/load-tests.md): relayd, built as the
# production image (Dockerfile) builds it, and the load generator. For
# tests only; nothing secret is baked in.
FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY internal/ ./internal/
COPY sdk/ ./sdk/
COPY cmd/ ./cmd/
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=loadtest" -o /out/relayd ./cmd/apps/relayd \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/loadgen ./cmd/apps/loadgen

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/relayd /out/loadgen /usr/local/bin/
USER nobody
CMD ["/usr/local/bin/relayd", "-config", "/etc/relayd/config.yaml"]
