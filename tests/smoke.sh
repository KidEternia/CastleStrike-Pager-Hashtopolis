#!/usr/bin/env bash
# Offline smoke tests: no real handshakes, API keys or backend access.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
bash -n "$ROOT/payload.sh"
bash -n "$ROOT/config.sh"
command -v jq >/dev/null
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/pager" "$TMP/bin"
cp "$ROOT/payload.sh" "$TMP/pager/payload.sh"
cat > "$TMP/pager/config.sh" <<'CONFIG'
export HASHTOPOLIS_API_URL="http://127.0.0.1:18082/api/v2"
export HASHTOPOLIS_TOKEN="FAKE_TEST_TOKEN"
export HASH_TYPE=22000
export ACCESS_GROUP_ID=1
export SECRET_HASHLIST=true
export PRETASK_ID=8
export CRACKER_BINARY_ID=3
export AUTHORIZED_BSSIDS="02:11:22:33:44:55"
export REQUIRE_HTTPS=false
CONFIG
printf 'WPA*02*not-a-real-handshake\n' > "$TMP/test.22000"
cat > "$TMP/bin/curl" <<'FAKECURL'
#!/usr/bin/env bash
set -euo pipefail
out="" method="GET" url="" input=""
while (($#)); do
  case "$1" in
    -o) out="$2"; shift 2;;
    -X) method="$2"; shift 2;;
    --data-binary) input="$2"; shift 2;;
    -H|-w|--connect-timeout|--max-time) shift 2;;
    -sS) shift;;
    *) url="$1"; shift;;
  esac
done
[[ -n "$out" && -n "$url" ]]
case "$method:$url" in
  POST:*/api/v2/ui/hashlists)
    [[ "$input" == @* ]] || exit 1
    jq -e '.data.attributes.hashTypeId == 22000 and .data.attributes.isSecret == true and .data.attributes.sourceType == "paste"' "${input#@}" >/dev/null
    jq -e '.data.attributes.sourceData | length > 0' "${input#@}" >/dev/null
    printf '%s' '{"data":{"id":"12"}}' > "$out";;
  GET:*/api/v2/ui/pretasks/8)
    printf '%s' '{"data":{"attributes":{"attackCmd":"#HL# -a 0 #WL#","chunkTime":600,"statusTimer":5,"priority":100,"maxAgents":1}}}' > "$out";;
  GET:*/api/v2/ui/pretasks/8/pretaskFiles)
    printf '%s' '{"data":[{"id":"4"}]}' > "$out";;
  POST:*/api/v2/ui/tasks)
    jq -e '.data.attributes.hashlistId == 12 and .data.attributes.crackerBinaryId == 3 and .data.attributes.files == [4]' "${input#@}" >/dev/null
    printf '%s' '{"data":{"id":"99"}}' > "$out";;
  *) printf 'Unexpected mock request %s %s\n' "$method" "$url" >&2; exit 1;;
esac
printf '201'
FAKECURL
chmod +x "$TMP/bin/curl"
export PATH="$TMP/bin:$PATH"
export _ALERT_HANDSHAKE_HASHCAT_PATH="$TMP/test.22000"
export _ALERT_HANDSHAKE_AP_MAC_ADDRESS="02:11:22:33:44:55"
unset _ALERT_HANDSHAKE_PCAP_PATH || true
bash "$TMP/pager/payload.sh" | grep -q "created task 99"
# Disallowed BSSID must be rejected before contacting the mocked API.
export _ALERT_HANDSHAKE_AP_MAC_ADDRESS="02:11:22:33:44:99"
if bash "$TMP/pager/payload.sh" >"$TMP/disallowed.log" 2>&1; then
  echo "Unauthorized capture was accepted" >&2
  exit 1
fi
grep -q "Hashtopolis submission skipped (BSSID not authorized)" "$TMP/disallowed.log"
echo "Offline shell and API-mock tests passed"
