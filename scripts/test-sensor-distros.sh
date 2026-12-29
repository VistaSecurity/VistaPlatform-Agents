#!/usr/bin/env bash
# Run one built Linux sensor on the distributions it is released for, in
# containers: the library it captures with, libpcap, is libpcap.so.0.8 on
# Debian and Ubuntu and libpcap.so.1 on Fedora, RHEL and SUSE, and a binary
# that names one of them does not start on the others.
#
#   scripts/test-sensor-distros.sh SENSOR_BINARY [IMAGE ...]
#
# In each image, first as the image comes, without libpcap:
#   1. -version starts, and says packet capture is unavailable;
#   2. a scan finds the TLS server this script runs;
#   3. install-sensor.sh --check-dependencies refuses, naming the package;
# then with the distribution's own libpcap package installed:
#   4. -version names the library it loaded, and the installer's check passes;
#   5. a live capture on the container's interface observes a TLS handshake
#      with that server.
#
# Needs docker and a network the containers can install packages from. The
# containers run at the same time, on a docker network of their own; it and
# they are removed at the end. The images are named by tag, not digest: what a
# user installs today is the question.
set -euo pipefail
sensor=${1:?usage: test-sensor-distros.sh SENSOR_BINARY [IMAGE ...]}; shift
images=("$@")
[ ${#images[@]} -gt 0 ] || images=(debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 fedora:latest rockylinux:9 opensuse/leap:15.6)
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[ -x "$sensor" ] || { echo "test-sensor-distros.sh: $sensor is not an executable file" >&2; exit 1; }

id=vista-distros-$$
work=$(mktemp -d)
cleanup() {
  docker ps -aq --filter "label=$id" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/pkg"
cp "$sensor" "$work/pkg/crypto-sensor"
cp "$root/scripts/install-sensor.sh" "$work/pkg/"

docker network create "$id" >/dev/null
docker run -d --label "$id" --name "$id-server" --network "$id" debian:12 bash -c '
  apt-get update -q && apt-get install -y -q --no-install-recommends openssl &&
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /k.pem -out /c.pem -days 2 -subj /CN=distro-test.example &&
  exec openssl s_server -accept 443 -key /k.pem -cert /c.pem -www -quiet' >/dev/null
for _ in $(seq 60); do
  docker exec "$id-server" bash -c 'exec 3<>/dev/tcp/127.0.0.1/443' 2>/dev/null && ready=1 && break
  sleep 1
done
[ -n "${ready:-}" ] || { echo "test-sensor-distros.sh: the TLS server did not start" >&2; docker logs "$id-server" 2>&1 | tail -20 >&2; exit 1; }
server=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id-server")

cat > "$work/pkg/check.sh" <<'IN'
#!/bin/bash
set -uo pipefail
server=$1
fail() { echo "FAIL: $1"; [ -z "${2:-}" ] || echo "$2"; exit 1; }
cp -r /pkg /run-sensor && cd /run-sensor || exit 1
scan() { ./crypto-sensor scan --target "$server" --depth quick --format csv --quiet --out "$1"; }

out=$(./crypto-sensor -version 2>&1) || fail "the sensor does not start without libpcap" "$out"
grep -q '^Packet capture: unavailable: ' <<<"$out" || fail "without libpcap, -version does not say so" "$out"
scan scan.csv || fail "scan without libpcap"
grep -q '443.*TLS' scan.csv || fail "the scan did not find the TLS server" "$(cat scan.csv)"
if out=$(bash install-sensor.sh --check-dependencies 2>&1); then fail "the installer's check passed without libpcap" "$out"; fi

if command -v apt-get >/dev/null; then advice='apt-get install libpcap0.8'; apt-get update -q >/dev/null 2>&1; install=(apt-get install -y -q --no-install-recommends libpcap0.8)
elif command -v dnf >/dev/null; then advice='dnf install libpcap'; install=(dnf install -y -q libpcap)
elif command -v zypper >/dev/null; then advice='zypper install libpcap1'; install=(zypper -n -q install --repo repo-oss libpcap1) # one repository: refreshing them all takes minutes
else fail "no known package manager"; fi
grep -q "$advice" <<<"$out" || fail "the installer does not say '$advice'" "$out"
log=$("${install[@]}" 2>&1) || fail "${install[*]}" "$log"

out=$(./crypto-sensor -version 2>&1) || fail "-version with libpcap" "$out"
grep '^Packet capture: libpcap version ' <<<"$out" || fail "libpcap is installed and the sensor did not load it" "$out"
out=$(bash install-sensor.sh --check-dependencies 2>&1) || fail "the installer's check with libpcap" "$out"

./crypto-sensor capture --interface eth0 --duration 12s --out live.jsonl 2>capture.log &
sleep 3
scan /dev/null || fail "scan during the capture"
wait $! || fail "live capture" "$(cat capture.log)"
grep '"passive_observation"' live.jsonl | grep '"TLS"' | grep -qF "\"$server\"" ||
  fail "the live capture did not observe the TLS handshake with $server" "$(cat capture.log; head -c 2000 live.jsonl)"
echo "OK: starts and scans without libpcap; loads the distribution's; captures live"
IN

pids=()
for i in "${!images[@]}"; do
  docker run --rm --label "$id" --network "$id" --cap-add NET_RAW --cap-add NET_ADMIN \
    -v "$work/pkg:/pkg:ro" "${images[$i]}" bash /pkg/check.sh "$server" >"$work/$i.log" 2>&1 &
  pids+=($!)
done
status=0
for i in "${!images[@]}"; do
  if wait "${pids[$i]}"; then verdict=passed; else verdict=FAILED; status=1; fi
  echo "=== ${images[$i]}: $verdict"
  cat "$work/$i.log"
done
exit "$status"
