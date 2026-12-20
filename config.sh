#!/bin/bash
# CastleStrike Pager -> Hashtopolis 1.2.x (API v2)
# This file is sourced by payload.sh. Do not commit real tokens to Git.
export HASHTOPOLIS_API_URL="http://10.0.0.27:18082/api/v2"
export HASHTOPOLIS_TOKEN="REPLACE_WITH_SCOPED_API_TOKEN"
export HASH_TYPE=22000
export ACCESS_GROUP_ID=1
export SECRET_HASHLIST=true
export PRETASK_ID=1
export CRACKER_BINARY_ID=1

# Required: comma-separated BSSIDs belonging to YOUR authorized test access points.
# Example: "02:11:22:33:44:55,02:11:22:33:44:56"
export AUTHORIZED_BSSIDS=""

# Only enable inside an isolated, trusted lab. Use HTTPS or a VPN before
# transmitting authentication material across other networks.
export REQUIRE_HTTPS=false
