#!/bin/bash
# End-to-end test of the built artefacts. Runs INSIDE a container started by
# smoke-test.sh, with the repository at /src and the artefacts at /dist.
#
# It boots the real OVA in QEMU and checks what an administrator would do:
#   1. the OVA is a well-formed package and its manifest checksums hold
#   2. the appliance boots and the dashboard answers on HTTPS; the new release
#      boots on Proxmox-style VirtIO hardware and its QEMU guest agent answers
#   3. first sign-in (admin/admin -> forced password change) works
#   4. a junk upload is refused
#   5. uploading the .nsu performs a real upgrade through the host agent
#   6. an external database (a PostgreSQL server in this container): connect over
#      TLS, settings copied, an outage, recovery
#   6b. security events: syslog (UDP and TCP 514) from a configured node is received
#      and stored; one from any other address is refused
#   6c. DNS servers set in the dashboard are applied by the host agent (ns-dns)
#   7. uploading a release that cannot start is rolled back automatically
#   8. the console menu: first login, static address, time zone, back to DHCP (console-test.py)
#
# With FROM_OVA=<the .ova of an older release> the VM boots that release instead,
# so step 5 is a real upgrade from it to the version being built.
set -euo pipefail

SRC=/src; DIST=/dist; WORK=/work
VERSION=$(tr -d ' \t\r\n' < "$SRC/VERSION")
OVA=$DIST/netscaler-dashboard-appliance-$VERSION.ova
NSU=$DIST/netscaler-dashboard-upgrade-$VERSION.nsu
BASE=https://127.0.0.1:8443
JAR=$WORK/cookies
BOOT_TIMEOUT=${BOOT_TIMEOUT:-1800}       # generous: without KVM the VM is fully emulated

step() { printf '\n\033[1m[%s] %s\033[0m\n' "$(date +%H:%M:%S)" "$*"; }
pass() { printf '   \033[32mPASS\033[0m  %s\n' "$*"; }
die()  { printf '   \033[31mFAIL\033[0m  %s\n' "$*"; echo "--- last console output ---"; tail -n 40 "$WORK/serial.log" 2>/dev/null | tr -d '\r' || true; exit 1; }

[ -f "$OVA" ] && [ -f "$NSU" ] || { echo "artefacts for $VERSION not found in $DIST"; exit 1; }
BOOT_OVA=$OVA; BOOT_VERSION=$VERSION
if [ -n "${FROM_OVA:-}" ]; then
  [ -f "$FROM_OVA" ] || { echo "FROM_OVA=$FROM_OVA not found"; exit 1; }
  BOOT_OVA=$FROM_OVA
  BOOT_VERSION=$(basename "$FROM_OVA" | sed -nE 's/^netscaler-dashboard-appliance-([0-9]+\.[0-9]+\.[0-9]+)\.ova$/\1/p')
  [ -n "$BOOT_VERSION" ] || { echo "cannot tell the version of $FROM_OVA from its name"; exit 1; }
  echo "Upgrade test: booting release $BOOT_VERSION, upgrading to $VERSION"
fi
mkdir -p "$WORK/ova" "$WORK/boot"

step "Installing test tools"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends qemu-system-x86 qemu-utils curl jq ca-certificates python3 ssl-cert >/dev/null
apt-get install -y -qq --no-install-recommends postgresql >/dev/null      # after ssl-cert, so the cluster gets TLS

cleanup() { [ -f "$WORK/qemu.pid" ] && kill "$(cat "$WORK/qemu.pid")" 2>/dev/null || true; }
trap cleanup EXIT

# ------------------------------------------------------------------ 1. package
step "1. OVA package"
[[ "$(tar -tf "$OVA" | head -n 1)" == *.ovf ]] || die "the OVF descriptor is not the first member of the OVA"
tar -xf "$OVA" -C "$WORK/ova"
while read -r line; do
  f=$(sed -E 's/^SHA256\((.*)\)= .*$/\1/' <<<"$line"); want=${line##*= }
  [ "$(sha256sum "$WORK/ova/$f" | cut -d' ' -f1)" = "$want" ] || die "manifest checksum mismatch for $f"
done < "$WORK"/ova/*.mf
# ...and it has to cover the descriptor and the disk, or the loop above proved nothing
grep -q '^SHA256(.*\.ovf)= ' "$WORK"/ova/*.mf && grep -q '^SHA256(.*\.vmdk)= ' "$WORK"/ova/*.mf \
  || die "the manifest does not list both the descriptor and the disk"
( cd "$DIST" && sha256sum -c SHA256SUMS >/dev/null ) || die "SHA256SUMS does not match the artefacts"
qemu-img info "$WORK"/ova/*.vmdk | grep -q 'streamOptimized' || die "the disk is not a streamOptimized VMDK"
pass "descriptor first, manifest and SHA256SUMS verified, disk is streamOptimized VMDK"

# --------------------------------------------------------------------- 2. boot
step "2. Boot"
tar -xf "$BOOT_OVA" -C "$WORK/boot"
qemu-img convert -O qcow2 "$WORK"/boot/*.vmdk "$WORK/disk.qcow2"
accel="tcg,thread=multi"; [ -w /dev/kvm ] && accel=kvm
echo "   accelerator: $accel"
# The new release boots on the hardware Proxmox VE gives a VM - VirtIO SCSI,
# a VirtIO network card and the QEMU guest agent's channel; the upgrade test
# boots the older release on SATA and an E1000 card, as the OVA describes.
if [ "$BOOT_VERSION" = "$VERSION" ]; then
  hw="Proxmox-style: VirtIO SCSI, VirtIO network, guest agent channel"
  disk=(-device virtio-scsi-pci,id=scsi0 -device scsi-hd,drive=d0,bus=scsi0.0)
  nic=virtio-net-pci
  qga=(-chardev "socket,id=qga0,path=$WORK/qga.sock,server=on,wait=off" -device virtio-serial-pci
       -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0)
else
  hw="SATA disk, E1000 network"
  disk=(-device ide-hd,drive=d0,bus=ide.0); nic=e1000; qga=()
fi
echo "   hardware: $hw"
qemu-system-x86_64 -machine q35 -accel "$accel" -cpu max -smp 4 -m 2048 \
  -drive "file=$WORK/disk.qcow2,if=none,id=d0,format=qcow2" "${disk[@]}" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443,hostfwd=udp:127.0.0.1:5514-:514,hostfwd=tcp:127.0.0.1:5514-:514" -device "$nic,netdev=n0" \
  -chardev "socket,id=ser0,path=$WORK/serial.sock,server=on,wait=off,logfile=$WORK/serial.log" -serial chardev:ser0 \
  "${qga[@]}" -display none -daemonize -pidfile "$WORK/qemu.pid"

running_version() { curl -ks --max-time 5 "$BASE/healthz" 2>/dev/null | jq -r '.version // empty' 2>/dev/null || true; }
wait_version() {   # wait_version <version> <seconds>
  local deadline=$(( SECONDS + $2 ))
  while [ "$SECONDS" -lt "$deadline" ]; do
    [ "$(running_version)" = "$1" ] && return 0
    kill -0 "$(cat "$WORK/qemu.pid")" 2>/dev/null || die "the virtual machine exited"
    sleep 5
  done
  return 1
}
t0=$SECONDS
wait_version "$BOOT_VERSION" "$BOOT_TIMEOUT" || die "the dashboard did not answer on HTTPS within ${BOOT_TIMEOUT}s"
pass "booted from the shipped disk; dashboard $BOOT_VERSION answering on HTTPS after $(( SECONDS - t0 ))s"
# QEMU's user-mode network always leases 10.0.2.15; the login screen has to say so.
banner=""; for _ in $(seq 30); do
  grep -q 'NetScaler Dashboard appliance' "$WORK/serial.log" && grep -q 'https://10\.0\.2\.15/' "$WORK/serial.log" && { banner=1; break; }
  sleep 4
done
[ -n "$banner" ] || die "the console login screen does not show the appliance banner with its address"
grep -q 'First login' "$WORK/serial.log" || die "the console login screen does not show the first-login hint"
pass "console login screen shows the banner, the address the appliance was given and the first-login hint"

# What Proxmox asks the guest agent: is it there, which addresses, which OS - and
# what it must not be allowed to do (run commands, touch files).
if [ "${#qga[@]}" -gt 0 ]; then
  ask() { python3 "$SRC/appliance/qga.py" "$WORK/qga.sock" "$@"; }
  ok=""; for _ in $(seq 30); do ask guest-ping 2>/dev/null | jq -e 'has("return")' >/dev/null && { ok=1; break; }; sleep 4; done
  [ -n "$ok" ] || die "the QEMU guest agent does not answer on its virtio channel"
  ask guest-network-get-interfaces | jq -e '[.return[]."ip-addresses"[]?."ip-address"] | index("10.0.2.15")' >/dev/null \
    || die "the guest agent does not report the address 10.0.2.15: $(ask guest-network-get-interfaces)"
  os=$(ask guest-get-osinfo | jq -r '.return."pretty-name" // empty')
  [ -n "$os" ] || die "the guest agent does not report the operating system"
  r=$(ask guest-exec '{"path":"/bin/true"}')
  jq -e '.error.desc | test("disabled")' <<<"$r" >/dev/null || die "the guest agent runs commands for the hypervisor: $r"
  r=$(ask guest-file-open '{"path":"/etc/shadow"}')
  jq -e '.error.desc | test("disabled")' <<<"$r" >/dev/null || die "the guest agent opens files for the hypervisor: $r"
  pass "guest agent answers (address 10.0.2.15, $os); running commands and file access are refused"
fi

# ------------------------------------------------------------------ 3. sign-in
step "3. First sign-in"
api() { curl -ks -b "$JAR" -c "$JAR" "$@"; }
[ "$(api -o /dev/null -w '%{http_code}' "$BASE/api/appliance/status")" != 200 ] || die "the API answered without a login"
api -o /dev/null -d username=admin -d password=admin -d auth_source=local "$BASE/login"
case "$(api -o /dev/null -w '%{http_code}' "$BASE/api/appliance/status")" in
  403|302) ;;      # 403 from 1.16.3 on; releases before that redirect to the change-password page
  *) die "the default password was not forced to change" ;;
esac
api -o /dev/null -d current_password=admin -d new_password=Smoke-Test-123 -d confirm_password=Smoke-Test-123 "$BASE/change-password"
st=$(api "$BASE/api/appliance/status")
jq -e --arg v "$BOOT_VERSION" '.appliance == true and .version == $v and .appliance_version == $v' <<<"$st" >/dev/null \
  || die "unexpected appliance status: $st"
pass "default password must be changed; then signed in, appliance mode reported"

# ------------------------------------------------------------ 4. junk refused
step "4. A file that is not an upgrade"
head -c 300000 /dev/urandom > "$WORK/junk.nsu"
upload() { api -o "$WORK/resp.json" -w '%{http_code}' -H 'Content-Type: application/octet-stream' --data-binary "@$1" "$BASE/api/appliance/upgrade"; }
[ "$(upload "$WORK/junk.nsu")" = 400 ] || die "junk was not refused: $(cat "$WORK/resp.json")"
pass "refused: $(jq -r .error "$WORK/resp.json")"

wait_upgrade() {   # wait_upgrade <seconds>  -> prints the final state
  local deadline=$(( SECONDS + $1 )) state=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    state=$(api --max-time 5 "$BASE/api/appliance/status" 2>/dev/null | jq -r '.upgrade.state // empty' 2>/dev/null || true)
    case "$state" in success|failed|rolled_back) echo "$state"; return 0 ;; esac
    sleep 5
  done
  echo "timeout(${state:-no answer})"
}

# ------------------------------------------------------------------ 5. upgrade
step "5. Upgrade by upload"
[ "$(upload "$NSU")" = 200 ] || die "the upgrade bundle was refused: $(cat "$WORK/resp.json")"
state=$(wait_upgrade 1200)
msg=$(api "$BASE/api/appliance/status" | jq -r '.upgrade.message')
[ "$state" = success ] || die "upgrade ended as '$state': $msg"
[ "$(running_version)" = "$VERSION" ] || die "the dashboard is not healthy after the upgrade"
st=$(api "$BASE/api/appliance/status")
jq -e --arg v "$VERSION" '.version == $v and .appliance_version == $v' <<<"$st" >/dev/null \
  || die "after the upgrade the appliance does not report $VERSION for both the dashboard and the host layer: $st"
pass "host agent verified, loaded and restarted: $msg"
[ "$BOOT_VERSION" = "$VERSION" ] || pass "that was a real upgrade from release $BOOT_VERSION; the sign-in and settings were kept"

# ---------------------------------------------------------- 6. external database
step "6. External database"
# A PostgreSQL server in this container. From inside the VM, QEMU's user-mode
# network reaches this container's loopback as 10.0.2.2.
PGV=$(ls /usr/lib/postgresql | sort -V | tail -n 1); PGPW=Smoke-Db-123
pg_ctlcluster "$PGV" main start 2>/dev/null || true
for _ in $(seq 30); do pg_isready -q -h 127.0.0.1 && break; sleep 1; done
pg() { su postgres -c "psql -d ${2:-postgres} -Atqc \"$1\""; }
pg "CREATE ROLE nsd LOGIN PASSWORD '$PGPW'"; pg "CREATE DATABASE nsd OWNER nsd"
[ "$(pg 'SHOW ssl')" = on ] || die "test setup: the PostgreSQL server has no TLS"
dbcfg() { jq -nc --arg pw "$1" '{type:"postgresql",host:"10.0.2.2",port:5432,database:"nsd",username:"nsd",password:$pw,tls:"on"}'; }
dbpost() { api -o "$WORK/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$2" "$BASE$1"; }
dbwait() {   # dbwait <true|false> <seconds>: until the dashboard reports that connection state
  local deadline=$(( SECONDS + $2 ))
  while [ "$SECONDS" -lt "$deadline" ]; do
    [ "$(api --max-time 15 "$BASE/api/database" | jq -r '.connected' 2>/dev/null)" = "$1" ] && return 0
    sleep 4
  done
  return 1
}
[ "$(api "$BASE/api/database" | jq -r .backend)" = builtin ] || die "the appliance does not start on the built-in store"
[ "$(dbpost /api/database/test "$(dbcfg wrong-password)")" = 400 ] || die "a wrong database password was accepted"
[ "$(dbpost /api/database/test "$(dbcfg "$PGPW")")" = 200 ] || die "the connection test failed: $(cat "$WORK/resp.json")"
[ "$(pg "SELECT count(*) FROM pg_tables WHERE tablename LIKE 'nsd\\_%'" nsd)" = 0 ] || die "the connection test left tables behind"
[ "$(dbpost /api/database "$(dbcfg "$PGPW")")" = 200 ] || die "could not connect the database: $(cat "$WORK/resp.json")"
jq -e '.status.backend == "external" and .status.connected == true' "$WORK/resp.json" >/dev/null || die "not connected: $(cat "$WORK/resp.json")"
server=$(jq -r .status.server "$WORK/resp.json")
docs=$(pg "SELECT string_agg(name, ',' ORDER BY name) FROM nsd_settings" nsd)
[[ ",$docs," == *,auth,* && ",$docs," == *,meta,* ]] || die "the settings copy is not in the database (found: $docs)"
[ "$(pg "SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.usename = 'nsd' AND s.ssl" nsd)" -ge 1 ] \
  || die "the dashboard's connection to the database is not encrypted"
pass "connected to $server over TLS from inside the appliance; settings copied ($docs)"
pg_ctlcluster -m fast "$PGV" main stop
dbwait false 120 || die "the dashboard did not notice the database going away"
[ "$(api -o /dev/null -w '%{http_code}' --max-time 20 "$BASE/api/appliance/status")" = 200 ] || die "the dashboard stopped answering while the database was down"
pg_ctlcluster "$PGV" main start
dbwait true 180 || die "the dashboard did not reconnect to the database"
pass "survives the database going away and reconnects by itself"

# ------------------------------------------------------- 6b. security events
step "6b. Security events by syslog"
# Messages forwarded into the VM by QEMU arrive from 10.0.2.2, so that is the
# "NetScaler" here: a node with that address is configured first.
inst='{"instances":[{"name":"Smoke","mode":"standalone","primary":{"ip":"10.0.2.2","username":"nsapi","password":"smoke-unused","port":80,"protocol":"http"}}]}'
[ "$(dbpost /api/settings "$inst")" = 200 ] || die "could not configure the test instance: $(cat "$WORK/resp.json")"
iid=$(jq -r '.instances[0].id' "$WORK/resp.json")
[ -n "$iid" ] && [ "$iid" != null ] || die "no instance id in: $(cat "$WORK/resp.json")"
now=$(date -u +%m/%d/%Y:%H:%M:%S)
printf '<134> %s GMT ns-smoke 0-PPE-0 : default APPFW APPFW_SQL 701 0 :  203.0.113.9 701-PPE0 - smoke_profile https://gw.example.com/nf/auth/doAuthentication.do SQL Keyword check failed for field login <blocked>' "$now" > /dev/udp/127.0.0.1/5514
line=$(printf '<134> %s GMT ns-smoke 0-PPE-0 : default RESPONDER Message 702 0 :  "Max login attempts detected from 203.0.113.50 to gw.example.com /nf/auth/doAuthentication.do Possible brute force login attack"' "$now")
printf '%s\n' "$line" > /dev/tcp/127.0.0.1/5514
got=""
for _ in $(seq 30); do
  got=$(api "$BASE/api/security/events?instance=$iid&range=1h" | jq -r '[.events[].etype] | sort | join(",")' 2>/dev/null || true)
  [ "$got" = "APPFW_SQL,BRUTE_FORCE_BLOCK" ] && break
  sleep 2
done
[ "$got" = "APPFW_SQL,BRUTE_FORCE_BLOCK" ] || die "the syslog messages were not received and stored (got '$got')"
[ "$(pg "SELECT count(*) FROM nsd_security_events WHERE etype IN ('APPFW_SQL','BRUTE_FORCE_BLOCK')" nsd)" = 2 ] \
  || die "the security events are not in the external database"
act=$(api "$BASE/api/security/activity?instance=$iid&range=1h")
jq -e '.kpi.waf == 1 and .kpi.waf_blocked == 1 and .kpi.brute_force == 1 and (.receiver.listening.udp and .receiver.listening.tcp)' <<<"$act" >/dev/null \
  || die "unexpected activity summary: $act"
pass "a WAF violation (UDP) and a brute-force block (TCP) received on port 514 and stored in the external database"
# the same address is now removed from the instance: its messages must be refused
[ "$(dbpost /api/settings '{"instances":[{"id":"'"$iid"'","name":"Smoke","mode":"standalone","primary":{"ip":"192.0.2.250","username":"nsapi","password":"smoke-unused","port":80,"protocol":"http"}}]}')" = 200 ] \
  || die "could not change the test instance"
printf '<134> %s GMT ns-smoke 0-PPE-0 : default APPFW APPFW_XSS 703 0 :  203.0.113.9 703-PPE0 - smoke_profile https://gw.example.com/x Cross-site script check failed <blocked>' "$now" > /dev/udp/127.0.0.1/5514
sleep 4
[ "$(pg "SELECT count(*) FROM nsd_security_events WHERE etype = 'APPFW_XSS'" nsd)" = 0 ] || die "a message from an address that is not a node was stored"
api "$BASE/api/security/activity?instance=$iid&range=1h" | jq -e '.receiver.rejected | map(.sender) | index("10.0.2.2") != null' >/dev/null \
  || die "the refused sender is not listed"
pass "a message from an address that is not a configured node is refused and listed"

# --------------------------------------------------------------- 6c. DNS servers
step "6c. DNS servers set from the dashboard"
dns_state() { api --max-time 5 "$BASE/api/appliance/dns" 2>/dev/null | jq -r '.status.state + " " + ((.status.servers // []) | join(","))' 2>/dev/null || true; }
dns_set() {   # dns_set <json array> <expected servers csv>
  [ "$(api -o "$WORK/resp.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"servers\": $1}" "$BASE/api/appliance/dns")" = 200 ]     || die "the DNS servers were refused: $(cat "$WORK/resp.json")"
  local i
  for i in $(seq 60); do
    sleep 3
    [ "$(dns_state)" = "applied $2" ] && [ -n "$(running_version)" ] && return 0
  done
  die "the DNS servers were not applied (last: $(dns_state))"
}
[ "$(api -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"servers": ["not-an-ip"]}' "$BASE/api/appliance/dns")" = 400 ]   || die "a DNS server that is not an address was accepted"
dns_set '["192.0.2.53", "198.51.100.53"]' "192.0.2.53,198.51.100.53"
pass "DNS servers applied by the host agent; the dashboard came back after its restart"
# A site DNS server serving an Active Directory .local domain: a DNS server in this
# container (10.0.2.2 from inside the VM). systemd-resolved sends .local names to
# DNS servers only when the link routes that domain to them.
python3 "$SRC/appliance/test-dns-server.py" 127.0.0.1 53 ddc01.lab.local=192.0.2.44 &
DNS_PID=$!
sleep 1
kill -0 "$DNS_PID" 2>/dev/null || die "test setup: the test DNS server did not start"
dns_set '["10.0.2.2"]' "10.0.2.2"
look() { api --max-time 20 -H 'Content-Type: application/json' -d "{\"name\": \"$1\"}" "$BASE/api/appliance/dns/lookup"; }
res=$(look ddc01.lab.local)
jq -e '.addresses | index("192.0.2.44") != null' <<<"$res" >/dev/null || die "a .local name is not resolved through the DNS server: $res"
res=$(look nothing-here.lab.local)
jq -e '(.addresses | length) == 0 and (.error | test("does not exist"))' <<<"$res" >/dev/null || die "a missing .local name: unexpected answer $res"
pass "a .local name (Active Directory) is asked of the DNS server and resolved; a missing one is reported as missing"
kill "$DNS_PID" 2>/dev/null || true
dns_set '[]' ""
pass "DNS servers cleared again"

# ----------------------------------------------------------------- 7. rollback
step "7. A release that cannot start"
# A real, loadable image whose command does not exist: the container can never
# become healthy, so the agent has to bring the previous version back.
B=$WORK/bad; mkdir -p "$B/img" "$B/empty"
tar -cf "$B/img/layer.tar" -C "$B/empty" .
lsha=$(sha256sum "$B/img/layer.tar" | cut -d' ' -f1)
cat > "$B/config.json" <<EOF
{"architecture":"amd64","os":"linux","config":{"Cmd":["/this-release-cannot-start"],"Labels":{"org.opencontainers.image.version":"99.0.0"}},"rootfs":{"type":"layers","diff_ids":["sha256:$lsha"]}}
EOF
csha=$(sha256sum "$B/config.json" | cut -d' ' -f1)
mv "$B/config.json" "$B/img/$csha.json"
echo "[{\"Config\":\"$csha.json\",\"RepoTags\":[\"netscaler-dashboard:99.0.0\"],\"Layers\":[\"layer.tar\"]}]" > "$B/img/manifest.json"
tar -czf "$B/image.tar.gz" -C "$B/img" manifest.json "$csha.json" layer.tar
cat > "$B/manifest.json" <<EOF
{"format":1,"product":"netscaler-dashboard","version":"99.0.0",
 "image":{"file":"image.tar.gz","ref":"netscaler-dashboard:99.0.0","sha256":"$(sha256sum "$B/image.tar.gz" | cut -d' ' -f1)"}}
EOF
tar --format=ustar -cf "$WORK/bad.nsu" -C "$B" manifest.json image.tar.gz
[ "$(upload "$WORK/bad.nsu")" = 200 ] || die "the test bundle was refused: $(cat "$WORK/resp.json")"
state=$(wait_upgrade 1500)
msg=$(api "$BASE/api/appliance/status" | jq -r '.upgrade.message')
[ "$state" = rolled_back ] || die "expected a rollback, got '$state': $msg"
wait_version "$VERSION" 120 || die "the previous version is not serving after the rollback"
api "$BASE/api/appliance/status" | jq -e '.appliance == true' >/dev/null || die "the session/data did not survive the rollback"
pass "rolled back by itself: $msg"
dbwait true 180 || die "the database connection did not come back after the rollback"
pass "the external database is connected again after the restart"

# ------------------------------------------------------------------ 8. console
step "8. Console menu"
python3 "$SRC/appliance/console-test.py" "$WORK/serial.sock" "$BASE" || die "the console menu test failed"

if [ "$BOOT_VERSION" = "$VERSION" ]; then
  printf '\n\033[1;32mAll appliance checks passed for %s.\033[0m\n' "$VERSION"
else
  printf '\n\033[1;32mAll appliance checks passed for the upgrade %s -> %s.\033[0m\n' "$BOOT_VERSION" "$VERSION"
fi
