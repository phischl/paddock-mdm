# pgBackRest for the control plane's PostgreSQL databases (plan M6a decision 4, ADR 0016) on the pinned Debian base,
# from the PostgreSQL project's apt repository (PGDG): Debian's 2.55.1 knows no PostgreSQL 19 (ADR 0064 amendment
# 2026-12-10 point 1, plan M23 decision 4). It runs as uid 999, the postgres user of the PostgreSQL image, because it
# reads the data directories of the databases it backs up.
ARG COMPILER_RUNTIME_IMAGE

# The repository's signing key is a file of this repository, taken from the pinned official postgres image and compared
# with https://www.postgresql.org/media/keys/ACCC4CF8.asc. The build stops unless the file holds exactly the one key
# with this fingerprint: apt trusts every key of a signed-by file.
FROM ${COMPILER_RUNTIME_IMAGE} AS pgdg-key
RUN apt-get update && apt-get install -y --no-install-recommends gpg && rm -rf /var/lib/apt/lists/*
COPY deploy/compose/pgbackrest/pgdg.asc /pgdg.asc
RUN want=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8 \
    && fprs="$(gpg --show-keys --with-colons /pgdg.asc | awk -F: '$1 == "pub" { want = 1; next } want && $1 == "fpr" { print $10; want = 0 }')" \
    && if [ "$fprs" != "$want" ]; then \
         echo "pgdg.asc: primary key fingerprint(s) '$(echo $fprs)', want exactly $want" >&2; exit 1; \
       fi

FROM ${COMPILER_RUNTIME_IMAGE}
ARG PGBACKREST_VERSION
COPY --from=pgdg-key /pgdg.asc /etc/apt/keyrings/pgdg.asc
COPY deploy/compose/pgbackrest/pgdg.pref /etc/apt/preferences.d/pgdg.pref
# apt-get upgrade: security fixes released after the pinned base digest (trivy image scan). ca-certificates comes from
# Debian first: the PGDG source is HTTPS. The policy check fails the build unless the pin holds: PGDG at priority 1 for
# every package but pgbackrest and libpq5 (990), so nothing else of the image comes from PGDG.
RUN test -n "$PGBACKREST_VERSION" || { echo "build argument PGBACKREST_VERSION is not set (versions.env)" >&2; exit 1; } \
    && apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates \
    && echo "deb [signed-by=/etc/apt/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt trixie-pgdg main" \
       >/etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-cache policy && apt-cache policy pgbackrest libpq5 postgresql-common \
    && apt-cache policy pgbackrest libpq5 postgresql-common | awk ' \
         /^[^ ].*:$/ { pkg = substr($0, 1, length($0) - 1); next } \
         /^( \*\*\* |     )[^ ]+ -?[0-9]+$/ { prio = $NF; next } \
         $2 ~ /^https:\/\/apt\.postgresql\.org\// { \
           want = (pkg == "pgbackrest" || pkg == "libpq5") ? 990 : 1; seen[pkg] = 1; \
           if (prio != want) { print "apt pin: " pkg " from PGDG has priority " prio ", want " want > "/dev/stderr"; bad = 1 } } \
         END { if (!seen["pgbackrest"] || !seen["libpq5"] || !seen["postgresql-common"]) { \
           print "apt pin: PGDG does not offer pgbackrest, libpq5 and postgresql-common" > "/dev/stderr"; bad = 1 } \
           exit bad }' \
    && apt-get install -y --no-install-recommends "pgbackrest=$PGBACKREST_VERSION" \
    && pgbackrest version | grep -qx "pgBackRest ${PGBACKREST_VERSION%%-*}" \
    # Priority 1 still lets apt take a package that only PGDG has as a dependency: the installed version of every package
    # but pgbackrest and libpq5 must come from Debian.
    && apt-cache policy $(dpkg-query -W -f '${Package} ') | awk ' \
         function done() { \
           if (inst && pgdg && !deb) { \
             if (pkg == "pgbackrest") ok = 1; \
             else if (pkg != "libpq5") { print "apt pin: " pkg " was installed from PGDG" > "/dev/stderr"; bad = 1 } } \
           inst = pgdg = deb = 0 } \
         /^[^ ].*:$/ { done(); pkg = substr($0, 1, length($0) - 1); next } \
         /^( \*\*\* |     )[^ ]+ -?[0-9]+$/ { done(); inst = ($1 == "***"); next } \
         inst && $2 ~ /^https:\/\/apt\.postgresql\.org\// { pgdg = 1 } \
         inst && $2 ~ /^https?:\/\/deb\.debian\.org\// { deb = 1 } \
         END { done(); if (!ok) { print "apt pin: pgbackrest was not installed from PGDG" > "/dev/stderr"; bad = 1 } exit bad }' \
    && rm -rf /var/lib/apt/lists/* \
    && if id postgres >/dev/null 2>&1; then groupmod --gid 999 postgres && usermod --uid 999 --gid 999 postgres; \
       else groupadd --system --gid 999 postgres \
         && useradd --system --uid 999 --gid 999 --home-dir /var/lib/postgresql --shell /usr/sbin/nologin postgres; fi \
    && rm -f /etc/pgbackrest.conf && rm -rf /etc/pgbackrest \
    # ssl-cert (a dependency) generates a snakeoil key pair nothing here uses.
    && rm -f /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem \
    # No major's data directory (plan M23 decision 3): run.sh creates the one of a restore target. The mount point of the
    # data volumes gets the PostgreSQL image's 1777: Docker copies it into an empty volume mounted at
    # /var/lib/postgresql, so that a restore into a fresh volume can create the major's directory and a later pg_upgrade
    # the next major's. /backup-repo is the mount point of the local repository (plan M15 decision 17): Docker copies
    # its owner into the empty volume backup-repo, which the backup role (uid 999 too) shares.
    && install -d -o 999 -g 999 -m 750 /backup-repo \
    && install -d -o 999 -g 999 -m 700 /var/log/pgbackrest /var/lib/pgbackrest /tmp/pgbackrest \
       /pgbackrest-spool/paddock /pgbackrest-spool/authentik \
    && install -d -o 999 -g 999 -m 1777 /var/lib/postgresql \
    && install -d -o 999 -g 999 -m 2775 /var/run/postgresql
COPY --chmod=0755 deploy/compose/pgbackrest/run.sh /usr/local/bin/paddock-pgbackrest
USER 999:999
ENTRYPOINT ["/usr/local/bin/paddock-pgbackrest"]
