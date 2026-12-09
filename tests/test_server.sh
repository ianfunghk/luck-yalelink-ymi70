#!/usr/bin/env bash
# End-to-end test of yale_server.py in dry-run mode (no Bluetooth, no lock).
#
# Creates its own scratch directory, so a fresh clone needs nothing but
# requirements.txt installed (see README "Setup").  Needs bash + curl; on
# Windows run the pytest twin instead (same checks, any OS):
#     python -m pytest tests/test_server_process.py -q
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-./.venv/bin/python}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="$(command -v python3)"
fi

WORK="$(mktemp -d)"
trap '{ kill ${SRV:-} 2>/dev/null; wait ${SRV:-} 2>/dev/null; } ; rm -rf "$WORK"' EXIT

export PYTHONDONTWRITEBYTECODE=1
# Do not read a developer's real ``.env``: this script must depend only on the
# variables it exports below (the pytest twin does the same).
export YALELINK_ENV_FILE="$WORK/no-such.env"
export YALELINK_ADDRESS="00:00:00:00:00:00"
export YALELINK_KEY_FILE="$WORK/test-key"
export YALELINK_TOKEN="test-token-$(date +%s)"
export YALELINK_PORT="8799"
export YALELINK_BIND="127.0.0.1"
export YALELINK_DRY_RUN="1"
export YALELINK_RATE_LIMIT="0.5"
echo "EF58FCCE6B9A0000" > "$WORK/test-key"

"$PYTHON" -B yale_server.py > "$WORK/server.log" 2>&1 &
SRV=$!
for i in $(seq 1 30); do curl -s -o /dev/null "http://127.0.0.1:$YALELINK_PORT/" && break; sleep 0.2; done

pass=0; fail=0
check() { # name expected_status actual_status
  if [ "$2" = "$3" ]; then echo "  ok   $1 ($3)"; pass=$((pass+1)); else echo "  FAIL $1 (want $2 got $3)"; fail=$((fail+1)); fi
}

echo "== auth =="
check "root without token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$YALELINK_PORT/)"
check "unlock without token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$YALELINK_PORT/unlock)"
check "wrong token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer nope' -X POST http://127.0.0.1:$YALELINK_PORT/unlock)"
check "root with token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/)"

echo "== browser form flow (token in a hidden field) =="
PAGE="$(curl -s "http://127.0.0.1:$YALELINK_PORT/?token=$YALELINK_TOKEN")"
HIDDEN="token=$(printf '%s' "$YALELINK_TOKEN" | sed 's/[^A-Za-z0-9_-]/\\&/g')"
check_x() { # name needle haystack
  case "$3" in *"$2"*) echo "  ok   $1"; pass=$((pass+1));; *) echo "  FAIL $1"; fail=$((fail+1));; esac
}
check_x "page embeds the token in the forms" "name=token value=\"$YALELINK_TOKEN\"" "$PAGE"
check "form unlock with hidden token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "$HIDDEN" http://127.0.0.1:$YALELINK_PORT/unlock)"
check "form unlock without token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$YALELINK_PORT/unlock)"
sleep 0.6   # let the rate-limit window expire before the admin flow below

echo "== admin unlock (dry-run) =="
check "unlock with token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $YALELINK_TOKEN" -X POST http://127.0.0.1:$YALELINK_PORT/unlock)"
check "immediate second unlock -> 429 rate limited" 429 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $YALELINK_TOKEN" -X POST http://127.0.0.1:$YALELINK_PORT/unlock)"
sleep 0.6
check "after rate window -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $YALELINK_TOKEN" -X POST http://127.0.0.1:$YALELINK_PORT/unlock)"

echo "== guest links =="
LINK=$(curl -s -H "Authorization: Bearer $YALELINK_TOKEN" -X POST -d "ttl=5&label=test" http://127.0.0.1:$YALELINK_PORT/guest | grep -o "http://[^'<]*" | head -1)
echo "  link: $LINK"
[ -n "$LINK" ] && { echo "  ok   guest link created"; pass=$((pass+1)); } || { echo "  FAIL no link"; fail=$((fail+1)); }
sleep 0.6
check "guest link first use -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$LINK")"
sleep 0.6
check "guest link second use -> 410 gone" 410 "$(curl -s -o /dev/null -w '%{http_code}' "$LINK")"
check "bogus guest code -> 410" 410 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$YALELINK_PORT/g/bogus)"
check "guest creation without token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d 'ttl=5' http://127.0.0.1:$YALELINK_PORT/guest)"

echo "== status =="
check "status with token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/status)"
check "status without token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$YALELINK_PORT/status)"
echo "  events: $(curl -s -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/status | "$PYTHON" -c 'import sys,json; d=json.load(sys.stdin); print(len(d["events"]), "recorded")')"

echo "== JSON API (web-bridge) =="
check "api health without token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$YALELINK_PORT/api/health)"
check_x "api health names the bridge" 'yalelink-bridge' "$(curl -s http://127.0.0.1:$YALELINK_PORT/api/health)"
check "api status without token -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$YALELINK_PORT/api/status)"
check "api status with token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/api/status)"
check "api status with ?token= -> 401 (header only)" 401 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$YALELINK_PORT/api/status?token=$YALELINK_TOKEN")"
sleep 0.6
check "api unlock with token -> 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/api/unlock)"
check "immediate second api unlock -> 429" 429 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/api/unlock)"
sleep 0.6
check_x "api unlock body is JSON ok" '"ok": true' "$(curl -s -X POST -H "Authorization: Bearer $YALELINK_TOKEN" http://127.0.0.1:$YALELINK_PORT/api/unlock)"
check "api OPTIONS from an unlisted origin -> 403" 403 "$(curl -s -o /dev/null -w '%{http_code}' -X OPTIONS -H 'Origin: https://evil.example' http://127.0.0.1:$YALELINK_PORT/api/unlock)"
check "api health has no ACAO header by default" "" "$(curl -s -D - -o /dev/null -H 'Origin: https://me.github.io' http://127.0.0.1:$YALELINK_PORT/api/health | grep -i '^access-control-allow-origin' | tr -d '\r')"

echo
echo "passed=$pass failed=$fail"
[ "$fail" = 0 ]
