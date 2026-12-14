#!/bin/sh
# Regression test of PDK-1119, run by `make lint-caddy` in the pinned Caddy image with this directory mounted. The
# bundles site of Caddyfile.lab proxies to a stub object store that records every request line it receives. Requests
# whose raw path differs from its cleaned form (dot segments, encoded dot segments, an encoded slash, double slashes)
# must be answered 400 by the edge and never reach the store; a presigned GET (query with %2F, signature) and a plain
# package GET must arrive byte for byte.
set -u

dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cat >"$work/store.sh" <<'STUB'
#!/bin/sh
IFS= read -r request
printf '%s\n' "$request" >>"$STORE_LOG"
while IFS= read -r line; do
	[ "$line" = "$(printf '\r')" ] && break
done
printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'
STUB
chmod +x "$work/store.sh"
: >"$work/store.log"
export STORE_LOG="$work/store.log"
echo "127.0.0.1 rustfs paddock-api" >>/etc/hosts
nc -lk -p 9000 -e "$work/store.sh" 2>/dev/null &
store=$!

mkdir -p /etc/caddy
cp "$dir/guards.caddy" /etc/caddy/guards.caddy
PADDOCK_DOMAIN=paddock.localhost PADDOCK_INTERNAL_CIDRS=private_ranges PADDOCK_ADMIN_ALLOWED_CIDRS=private_ranges \
	CADDY_SERVERS_BLOCK="" caddy run --config "$dir/Caddyfile.lab" --adapter caddyfile >"$work/caddy.log" 2>&1 &
caddy=$!
tries=0
until nc -z 127.0.0.1 80; do
	tries=$((tries + 1))
	if [ $tries -gt 50 ]; then
		echo "FAIL caddy did not start:"
		tail -5 "$work/caddy.log"
		kill $store 2>/dev/null
		exit 1
	fi
	sleep 0.2
done

failed=0

# status PATH: the edge's status for a GET of PATH, sent unnormalised.
status() {
	curl -s -o /dev/null -w '%{http_code}' --path-as-is -H 'Host: bundles.paddock.localhost' "http://127.0.0.1$1"
}

# refused PATH: answered 400 and not forwarded.
refused() {
	before=$(wc -l <"$work/store.log")
	got=$(status "$1")
	after=$(wc -l <"$work/store.log")
	if [ "$got" != 400 ] || [ "$before" != "$after" ]; then
		echo "FAIL $1: status $got, forwarded $((after - before)) request(s), want 400 and none"
		failed=$((failed + 1))
	fi
}

# forwarded PATH [TARGET]: the store receives exactly TARGET (default: PATH) as request target.
forwarded() {
	: >"$work/store.log"
	got=$(status "$1")
	seen=$(tr -d '\r' <"$work/store.log")
	if [ "$got" != 200 ] || [ "$seen" != "GET ${2:-$1} HTTP/1.1" ]; then
		echo "FAIL $1: status $got, store saw [$seen], want 200 and GET ${2:-$1}"
		failed=$((failed + 1))
	fi
}

refused /packages/../paddock-bundles/x
refused /packages/../paddock-bundles/
refused /packages/%2e%2e/paddock-bundles/x
refused /packages/%2E%2E/paddock-agent-artifacts/releases/x
refused /packages/..%2fpaddock-bundles/x
refused /packages/%2e./paddock-bundles/x
refused /paddock-bundles/./x
refused /paddock-bundles/a/..
refused /paddock-bundles//x
refused //paddock-bundles/x
refused /paddock-bundles/a%2f%2fb
refused /packages/../paddock-bundles/x?X-Amz-Signature=abc

sig='X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AK%2F20261208%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=0a1b'
forwarded "/paddock-bundles/org/1/bundle.tar?$sig"
forwarded "/paddock-agent-artifacts/releases/1.2.3/a..b.bin?$sig"
forwarded /paddock-bundles/a%20b/x.json
forwarded /packages/paddock-agent/paddock-agent_1.2.3-1_amd64.deb \
	/paddock-agent-artifacts/packages/paddock-agent/paddock-agent_1.2.3-1_amd64.deb

kill $store $caddy 2>/dev/null
[ $failed -eq 0 ] && echo "cleanpath_test: ok"
exit $failed
