#!/bin/bash
# Tests the host-side DNS agent (rootfs/opt/ns-appliance/bin/ns-dns): it writes the
# networkd drop-ins for good addresses, refuses anything else without changing a
# thing, removes them for an empty list, and never follows a link planted in the
# data directory the dashboard container can write.
#
#   docker run --rm -v "$PWD:/src:ro" debian:13 bash /src/appliance/test-dns-agent.sh
set -u
[ -f /.dockerenv ] || { echo "run this inside a throwaway container (see the header)"; exit 2; }
export DEBIAN_FRONTEND=noninteractive
command -v jq >/dev/null 2>&1 || { apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y jq >/dev/null 2>&1; }

AGENT=/tmp/ns-dns
tr -d '\r' < /src/appliance/rootfs/opt/ns-appliance/bin/ns-dns > "$AGENT"; chmod +x "$AGENT"
export NS_DATA=/tmp/data NS_ROOT=/tmp/root NS_STAGE=/tmp/stage NS_LOCK=/tmp/ns-dns.lock NS_NO_APPLY=1
NET=$NS_DATA/network
DROP=$NS_ROOT/etc/systemd/network/20-ns-dhcp.network.d/50-ns-dashboard-dns.conf
DROP_S=$NS_ROOT/etc/systemd/network/10-ns-static.network.d/50-ns-dashboard-dns.conf
fails=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
req() { mkdir -p "$NET"; printf '%s' "$1" > "$NET/dns.json"; echo dns > "$NET/request"; "$AGENT" >/dev/null 2>&1; }
state() { jq -r .state "$NET/status.json" 2>/dev/null; }

rm -rf /tmp/data /tmp/root; mkdir -p "$NET"
req '{"servers":["192.0.2.53","2001:db8::53"]}'
if [ "$(state)" = applied ] && grep -qx 'DNS=192.0.2.53' "$DROP" && grep -qx 'DNS=2001:db8::53' "$DROP" \
   && grep -qx 'UseDNS=no' "$DROP" && [ -f "$DROP_S" ] && [ ! -e "$NET/request" ]; then ok "two servers written for DHCP and static, request consumed"
else bad "servers not written"; cat "$NET/status.json" 2>/dev/null; fi
[ "$(jq -r '.servers | join(",")' "$NET/status.json")" = "192.0.2.53,2001:db8::53" ] && ok "status lists the servers" || bad "status servers"

cp "$DROP" /tmp/before
req '{"servers":["192.0.2.53","evil; rm -rf /"]}'
[ "$(state)" = failed ] && cmp -s "$DROP" /tmp/before && ok "a non-address is refused, nothing changed" || bad "bad entry accepted"
req '{"servers":["127.0.0.1"]}'
[ "$(state)" = failed ] && cmp -s "$DROP" /tmp/before && ok "loopback refused" || bad "loopback accepted"
req '{"servers":["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4"]}'
[ "$(state)" = failed ] && ok "more than three refused" || bad "four servers accepted"

echo secret > /tmp/secret
rm -f "$NET/dns.json"; ln -s /tmp/secret "$NET/dns.json"; echo dns > "$NET/request"; "$AGENT" >/dev/null 2>&1
[ "$(state)" = failed ] && cmp -s "$DROP" /tmp/before && ok "dns.json as a link is not followed" || bad "followed a link"
rm -f "$NET/dns.json"

mv "$NET" /tmp/realnet; ln -s /tmp/realnet "$NET"; echo dns > /tmp/realnet/request
"$AGENT" >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ] && [ -e /tmp/realnet/request ] && ok "a linked network directory is refused" || bad "entered a linked directory"
rm -f "$NET"; mv /tmp/realnet "$NET"; rm -f "$NET/request"

rm -f "$NET/status.json"; mkdir "$NET/status.json"
req '{"servers":[]}'
if [ ! -e "$DROP" ] && [ ! -e "$DROP_S" ] && [ "$(state)" = applied ]; then ok "empty list removes the drop-ins (a planted status directory replaced)"
else bad "drop-ins not removed"; fi

echo; [ "$fails" -eq 0 ] && echo "all DNS agent checks passed" || { echo "$fails FAILED"; exit 1; }
