#!/usr/bin/env bash
# Runs the real service and the example next to it: register, confirm, sign in, two-factor, a key change and a theft.
set -euo pipefail
dir=$(mktemp -d)
export DATABASE=$dir/auth.db PORT=8198 NOTES_PORT=8199 AUTH_SECRET=$(openssl rand -base64 48)
at=http://localhost:$PORT
export ISSUER=$at
post() { curl -s "$at$1" -H 'Content-Type: application/json' -H "Authorization: Bearer ${3:-}" -d "$2"; }
serve() { node --disable-warning=ExperimentalWarning src/main.ts serve >> "$dir/log" & auth=$!; for _ in $(seq 50); do curl -sf $at/health > /dev/null && return; sleep 0.1; done; cat "$dir/log"; exit 1; }
serve
node examples/notes.ts > /dev/null & notes=$!
trap 'kill $auth $notes 2> /dev/null || true' EXIT

who='"email":"achieng@example.com","password":"correct horse battery"'
post /register "{$who}" | jq -r .message
sleep 0.5
token=$(grep -o '#[A-Za-z0-9_-]\{43\}' "$dir/log" | tail -1 | tr -d '#')
post /verify-email "{\"token\":\"$token\",\"password\":\"correct horse battery\"}"
time post /login "{$who}" > "$dir/in"
access=$(jq -r .accessToken "$dir/in")

curl -sf localhost:$NOTES_PORT -H "Authorization: Bearer $access" -d 'buy milk' > /dev/null
curl -sf localhost:$NOTES_PORT -H "Authorization: Bearer $access" | jq -ce '.notes == ["buy milk"]'
[ "$(curl -s -o /dev/null -w '%{http_code}' localhost:$NOTES_PORT -H "Authorization: Bearer ${access}x")" = 401 ]

# oathtool is someone else's program for making codes, so this checks that a real authenticator app would work.
secret=$(post /me/two-factor/start '{"password":"correct horse battery"}' "$access" | jq -r .secret)
post /me/two-factor/confirm "{\"code\":\"$(oathtool --totp -b "$secret")\"}" "$access" | jq -ce '.recoveryCodes | length == 10'
codeToken=$(post /login "{$who}" | jq -r .codeToken)
post /login/code "{\"codeToken\":\"$codeToken\",\"code\":\"$(oathtool --totp -b "$secret" -N 'now + 30 seconds')\"}" > "$dir/in"
refresh=$(jq -r .refreshToken "$dir/in")

kill $auth; wait $auth
node --disable-warning=ExperimentalWarning src/main.ts rotate-keys
serve
post /refresh "{\"refreshToken\":\"$refresh\"}" > "$dir/new"
curl -sf localhost:$NOTES_PORT -H "Authorization: Bearer $access" | jq -ce '.email == "achieng@example.com"'
sleep 11 # the example asks for new keys at most every ten seconds
curl -sf localhost:$NOTES_PORT -H "Authorization: Bearer $(jq -r .accessToken "$dir/new")" | jq -ce '.email == "achieng@example.com"'
post /refresh "{\"refreshToken\":\"$refresh\"}" | jq -ce '.error == "bad_token"' # the old one again: a thief
post /refresh "{\"refreshToken\":\"$(jq -r .refreshToken "$dir/new")\"}" | jq -ce '.error == "bad_token"'
echo "all good"
