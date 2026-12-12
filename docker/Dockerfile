# traefik-certs-dumper: a static Go binary on an empty image (scratch): no shell, no package manager, no OS packages
# that could have vulnerabilities. Runs as UID 65532; the health check is the binary itself (--healthcheck, it reads
# the time of the last successful check from /tmp). Base images are pinned by digest; Dependabot proposes updates.

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev COMMIT=unknown DATE=unknown
WORKDIR /src
COPY go.mod ./
COPY *.go ./
# no modules to download: the program uses the standard library only
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOTOOLCHAIN=local go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT -X main.date=$DATE" -o /out/traefik-certs-dumper . \
 && go version -m /out/traefik-certs-dumper \
 && mkdir -m 700 /out/tmp /out/output

FROM scratch
COPY --from=build /out/traefik-certs-dumper /traefik-certs-dumper
# /tmp for the health file (a tmpfs with a read-only root FS), /output as the default target
COPY --from=build --chown=65532:65532 /out/tmp /tmp
COPY --from=build --chown=65532:65532 /out/output /output
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/traefik-certs-dumper", "--healthcheck"]
ENTRYPOINT ["/traefik-certs-dumper"]
