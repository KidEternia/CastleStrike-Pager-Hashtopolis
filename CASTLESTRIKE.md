# CastleStrike Pager Hashtopolis v2 — development preview

**Status:** API-v2 adaptation committed to `feature/hashtopolis-v2-compat`; **NOT tested against a live Pager or Hashtopolis 1.2.1 instance.** Do not merge into `main` until tested.

Forked from ironwill647/Pager-Hashtopolis. (The same original source appears under Hunt-z.)

## Goal

Retain the Pager `handshake_captured` event flow: when an authorized lab Wi-Fi handshake is detected, use its Pager-provided Hashcat `.22000` data to create a Hashtopolis hashlist and an associated task. **The raw PCAP is not uploaded.**

## Dependencies

Pager runtime with Bash, curl, jq, base64, and optional tcpdump; Hashtopolis 1.2.x API v2; reachable backend API; suitable preconfigured task and cracker binary; connected Hashtopolis agents for job execution.

## Configuration

Edit `config.sh` locally on the Pager; **never commit the real token**:

- `HASHTOPOLIS_API_URL`: API root, e.g. `http://10.0.0.27:18082/api/v2` for isolated LAN testing. Prefer a TLS-protected URL for general use.
- `HASHTOPOLIS_TOKEN`: JWT scoped API token from the Hashtopolis web UI. Needs Hashlist create/read, Pretask read, Task create/read, and access to associated files.
- `PRETASK_ID`: numeric ID of your existing preconfigured task.
- `CRACKER_BINARY_ID`: numeric *cracker binary ID*, not the earlier legacy cracker **version ID**.
- `ACCESS_GROUP_ID`: approved access group.
- `AUTHORIZED_BSSIDS`: comma-separated AP BSSIDs for networks you own or are explicitly authorized to test. Required; unmatched captures are ignored.
- `REQUIRE_HTTPS`: set true when using an HTTPS endpoint.

The script uses `/api/v2/ui/hashlists`, `/api/v2/ui/pretasks/{id}`, `/api/v2/ui/pretasks/{id}/pretaskFiles`, and `/api/v2/ui/tasks`. Preconfigured-task parameters are copied into a new task, rather than invoking the legacy `task/runPretask` method.

## Before trying on the Pager

1. Confirm the Pager's `handshake_captured` event actually supplies `_ALERT_HANDSHAKE_HASHCAT_PATH` and `_ALERT_HANDSHAKE_AP_MAC_ADDRESS`.
2. Verify the API v2 token can read the selected pretask and its files. Do not share tokens in issues or screenshots.
3. Check that the pretask uses a compatible Hashcat attack command (including `#HL#`) and its file references are available.
4. On an **isolated authorized test WLAN**, validate one synthetic/test handshake. Confirm the new hashlist and task in Hashtopolis, and that no unrelated networks are processed.
5. If API v2 rejects a field, inspect the response on the backend and revise against the exact installed 1.2.1 OpenAPI schema.

## Limitations

- No live integration tests have been run here. API schema, token permissions, and Pager command support require verification on the user's actual devices.
- Transmitting WPA handshake material and bearer tokens over plain HTTP is inappropriate on untrusted networks. Keep the initial test isolated and configure TLS/VPN before broader use.
- Task creation is automatic on approved BSSIDs once the payload is enabled; ensure these networks are within the authorized test scope.
- This fork's initial changes have not implemented a permanent PCAP evidence archive.
