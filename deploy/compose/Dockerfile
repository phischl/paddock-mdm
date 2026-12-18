# paddock-server image (plan M0 decision 18). Build context: repository root.
ARG GO_BUILD_IMAGE
ARG NODE_IMAGE
ARG RUNTIME_IMAGE
ARG COMPILER_RUNTIME_IMAGE

# Portal: built in the pinned Node image, embedded into the binary. The portal and the Go build run on the build
# platform and cross-compile, so a multi-platform build needs QEMU only for the Debian-based compiler stage (plan M7b
# decision 2).
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/server/web
COPY server/web/package.json server/web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY server/web/ ./
COPY docs/assets/logo/ /src/docs/assets/logo/
RUN npm run build

# Go module downloads in the proxy layout (GOMODCACHE/cache/download). Empty here; CI replaces this stage with the
# runner's module cache through the named build context `gomodcache` (compose.ci-gomodcache.yaml), so that a warm cache
# never contacts proxy.golang.org (PDK-540). Every module from it is still verified against go.sum.
FROM scratch AS gomodcache

FROM --platform=$BUILDPLATFORM ${GO_BUILD_IMAGE} AS build
ARG TARGETOS TARGETARCH
# A module missing in /gomodcache (always, without the named context) falls through to the default proxy list; release
# builds pass file:///gomodcache alone, so a module missing there fails the build (PDK-1203).
ARG GOPROXY=file:///gomodcache,https://proxy.golang.org,direct
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-trimpath GOPROXY=${GOPROXY}
COPY go.work go.work.sum ./
COPY agent/go.mod agent/go.sum agent/
COPY cli/go.mod cli/go.sum cli/
COPY pkg/go.mod pkg/go.sum pkg/
COPY server/go.mod server/go.sum server/
COPY test/acceptance/go.mod test/acceptance/go.sum test/acceptance/
COPY test/load/go.mod test/load/
COPY test/system/go.mod test/system/go.sum test/system/
COPY tools/upstreamwatch/go.mod tools/upstreamwatch/
COPY tools/composelint/go.mod tools/composelint/go.sum tools/composelint/
COPY tools/migrationsfrozen/go.mod tools/migrationsfrozen/
COPY tools/renovatecheck/go.mod tools/renovatecheck/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=bind,from=gomodcache,target=/gomodcache \
    cd server && go mod download
COPY pkg/ pkg/
COPY server/ server/
COPY --from=web /src/server/web/dist/ server/web/dist/
# The release tag without the leading v; GET /api/v1/me answers it as server_version (PDK-430). Declared here so a
# new version does not invalidate the cached module download above.
ARG PADDOCK_VERSION=0.0.0-dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -ldflags="-s -w -X github.com/phischl/paddock-mdm/server/internal/buildinfo.Version=${PADDOCK_VERSION}" -o /out/paddock-server ./server/cmd/paddock-server
# The audit writer's export temp volume (PDK-593): a fresh named volume copies this directory's owner, so nonroot can
# write to it; distroless has no shell to create it.
RUN mkdir -p /out/export-tmp

# Compiler: the same binary in a Debian image whose visudo validates every rendered sudoers file (plan M3a decision
# 17). The compiler never runs sudo, so the image keeps no setuid binaries; visudo refuses to run for a uid without a
# passwd entry, hence the user nonroot with distroless' uid.
FROM ${COMPILER_RUNTIME_IMAGE} AS compiler
# apt-get upgrade: security fixes released after the pinned base digest (trivy image scan, `make scan-images`).
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends sudo && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -perm /6000 -type f -exec chmod ug-s {} + \
    && groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot
COPY --from=build /out/paddock-server /paddock-server
USER nonroot:nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/paddock-server"]

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/paddock-server /paddock-server
COPY --from=build --chown=nonroot:nonroot /out/export-tmp /var/lib/paddock/export-tmp
# Mount points of the backup role (plan M15 decision 15, uid 999 like pgBackRest): Docker copies their owner into the
# empty named volumes mounted there.
COPY --from=build --chown=999:999 /out/export-tmp /backup-repo
COPY --from=build --chown=999:999 /out/export-tmp /backup-targets
USER nonroot:nonroot
EXPOSE 8080 9090
ENTRYPOINT ["/paddock-server"]
