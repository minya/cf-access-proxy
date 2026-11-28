# syntax=docker/dockerfile:1
# Base images are pinned by digest (tag in the comment) so a rebuild months
# later uses the same toolchain and runtime. Refresh deliberately:
#   docker buildx imagetools inspect golang:1.26-alpine | grep -m1 Digest
FROM golang:1.26-alpine@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/cf-access-proxy ./cmd/cf-access-proxy

# Static binary, no shell, nonroot.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/cf-access-proxy /cf-access-proxy
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["/cf-access-proxy", "healthcheck"]
ENTRYPOINT ["/cf-access-proxy"]
