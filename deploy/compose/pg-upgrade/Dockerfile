# paddock-pg-upgrade: pg_upgrade of one Paddock cluster from the previous PostgreSQL major to the major of the pinned
# POSTGRES_IMAGE (ADR 0064 decision 1 and amendment 2026-12-10 point 3, plan M23 decisions 9 and 10). The pinned
# official image brings the new major and already configures the PostgreSQL apt repository (PGDG) with its signing key;
# the old major's server and client come from that same source, pinned to one exact packaging version.
ARG POSTGRES_IMAGE

FROM ${POSTGRES_IMAGE}
ARG PG_UPGRADE_OLD_PACKAGE
ARG PG_UPGRADE_FROM_MINOR
ARG AUTHENTIK_POSTGRES_IMAGE
USER root
# The old major's binaries must be at least as new as every cluster they open: pg_upgrade starts the old cluster with
# them, and a binary older than the cluster's last server is not guaranteed to read it. The bounds are the minor of
# Authentik's pin (when it runs the old major) and the minor of the previous release's POSTGRES_IMAGE
# (PG_UPGRADE_FROM_MINOR, derived by the Makefile from the previous v* tag). Checked before apt, so a wrong pin fails fast.
RUN set -eu; \
    pkg="${PG_UPGRADE_OLD_PACKAGE:-}"; from="${PG_UPGRADE_FROM_MINOR:-}"; old=$((PG_MAJOR - 1)); \
    case "$pkg" in "$old".[0-9]*-*) ;; *) echo "PG_UPGRADE_OLD_PACKAGE '$pkg' is no package version of PostgreSQL $old (versions.env)" >&2; exit 1 ;; esac; \
    minor="${pkg#"$old".}"; minor="${minor%%-*}"; \
    case "$minor" in ''|*[!0-9]*) echo "PG_UPGRADE_OLD_PACKAGE '$pkg' has no minor" >&2; exit 1 ;; esac; \
    case "$from" in ''|*[!0-9]*) echo "build argument PG_UPGRADE_FROM_MINOR is '$from', not the minor of the previous release's POSTGRES_IMAGE" >&2; exit 1 ;; esac; \
    if [ "$minor" -lt "$from" ]; then \
      echo "PG_UPGRADE_OLD_PACKAGE $pkg is below the previous release's PostgreSQL $old.$from" >&2; exit 1; fi; \
    tag="$(printf '%s' "${AUTHENTIK_POSTGRES_IMAGE:-}" | sed -n 's|^\([^@]*/\)\{0,1\}postgres:\([0-9][0-9]*\)\.\([0-9][0-9]*\).*|\2 \3|p')"; \
    [ -n "$tag" ] || { echo "build argument AUTHENTIK_POSTGRES_IMAGE '${AUTHENTIK_POSTGRES_IMAGE:-}' is no postgres:<major>.<minor> reference" >&2; exit 1; }; \
    set -- $tag; \
    if [ "$1" = "$old" ] && [ "$minor" -lt "$2" ]; then \
      echo "PG_UPGRADE_OLD_PACKAGE $pkg is below AUTHENTIK_POSTGRES_IMAGE's PostgreSQL $1.$2" >&2; exit 1; fi; \
    # apt trusts every key of the base image's signed-by file for the old major's packages: exactly the PostgreSQL
    # repository's key, as deploy/compose/pgbackrest/Dockerfile checks its copy.
    want=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8; \
    fprs="$(gpg --show-keys --with-colons /usr/local/share/keyrings/postgres.gpg.asc | awk -F: '$1 == "pub" { w = 1; next } w && $1 == "fpr" { print $10; w = 0 }')"; \
    if [ "$fprs" != "$want" ]; then echo "the base image's PGDG keyring holds '$(echo $fprs)', want exactly $want" >&2; exit 1; fi
# Server and client of the old major with the same packaging version: the server alone pulls the newest client, which
# can be a later build than the server (PDK-1130 P3). The packages of the base image stay as they are (apt-mark hold):
# the new major's binaries must be the ones of the pinned server image. apt-get upgrade: security fixes released after
# the pinned base digest (trivy image scan).
RUN set -eu; old=$((PG_MAJOR - 1)); \
    apt-get update; \
    apt-mark hold $(dpkg-query -W -f '${Status} ${Package}\n' | awk '$3 == "installed" && $4 ~ /^(postgresql|libpq)/ { print $4 }'); \
    apt-get upgrade -y --no-install-recommends; \
    apt-get install -y --no-install-recommends "postgresql-$old=$PG_UPGRADE_OLD_PACKAGE" "postgresql-client-$old=$PG_UPGRADE_OLD_PACKAGE"; \
    test -x "/usr/lib/postgresql/$old/bin/pg_ctl"; test -x "/usr/lib/postgresql/$PG_MAJOR/bin/pg_upgrade"; \
    rm -rf /var/lib/apt/lists/*; \
    # The base image's gosu (a Go binary for its root entry point) is never used here: the image runs as 999 with its
    # own entry point, and gosu's Go runtime fails the trivy gate.
    rm -f /usr/local/bin/gosu
COPY --chmod=0755 deploy/compose/pg-upgrade/run.sh /usr/local/bin/paddock-pg-upgrade
USER 999:999
WORKDIR /var/lib/postgresql
ENTRYPOINT ["/usr/local/bin/paddock-pg-upgrade"]
CMD []
