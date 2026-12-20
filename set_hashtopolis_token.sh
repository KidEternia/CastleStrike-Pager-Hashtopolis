#!/usr/bin/env bash
# Set a long Hashtopolis JWT on the WiFi Pineapple Pager safely.
# Noncanonical terminal mode avoids the ~4095-byte cooked-line input limit.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG="$DIR/config.sh"
[[ -f "$CONFIG" ]] || { echo "Missing config.sh" >&2; exit 1; }
[[ -t 0 ]] || { echo "Run this script in an interactive SSH terminal." >&2; exit 1; }
command -v stty >/dev/null || { echo "stty is required" >&2; exit 1; }

saved_tty="$(stty -g)"
restore_tty() { stty "$saved_tty" < /dev/tty || true; }
trap 'restore_tty' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "CastleStrike — long API token setup"
echo "Paste your complete JWT and press Enter (paste will be hidden)."
# Switch off canonical line buffering. Bash read consumes the whole input
# until Enter, even when it exceeds the terminal's 4095-byte canonical limit.
stty -icanon -echo min 1 time 0 < /dev/tty
IFS= read -r token < /dev/tty || { restore_tty; echo "Input failed" >&2; exit 1; }
restore_tty
printf '\n'
# Never accept a truncated token. Hashtopolis JWTs have 3 base64url segments.
if [[ ! "$token" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]; then
  echo "Invalid token structure (expected 3 JWT segments). No changes made." >&2
  exit 1
fi

printf -v escaped '%q' "$token"
umask 077
tmp="$(mktemp "$DIR/.config.sh.XXXXXX")"
trap 'restore_tty; rm -f "$tmp"' EXIT
found=0
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" == export\ HASHTOPOLIS_TOKEN=* ]]; then
    printf 'export HASHTOPOLIS_TOKEN=%s\n' "$escaped" >> "$tmp"
    found=$((found+1))
  else
    printf '%s\n' "$line" >> "$tmp"
  fi
done < "$CONFIG"
[[ "$found" -eq 1 ]] || { echo "Expected one HASHTOPOLIS_TOKEN setting; found $found." >&2; exit 1; }
chmod 600 "$tmp"
bash -n "$tmp"
mv -f "$tmp" "$CONFIG"
trap 'restore_tty' EXIT
unset token escaped
echo "Saved full JWT securely in config.sh (mode 600)."
echo "Token text not displayed."
