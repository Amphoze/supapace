# auth.sh IMAGE — the Authentication section's server routes of the built image, against the
# stand-ins of stand-ins.bash:
#   - the user actions (create, change, delete, invite, magic link, recovery) are refused to a
#     read_only member whatever its assertion says, and for a project whose Auth service is
#     off, before the control plane is asked for a token;
#   - a change of the Auth settings is refused without the purpose `authcfg`, and to a
#     read_only member under it, before it is sent; a body over 64 KiB, of another form, or with
#     a setting the platform does not manage is refused, naming the setting and no value;
#   - a user action by a developer asks the control plane for one token and sends it to the
#     project's Auth server alone, never answering it;
#   - a read shows every secret as null and names the ones set, for each role; a change is
#     sent once, the secret it carries reaches the control plane and no answer; a secret sent
#     empty is not sent; the control plane's refusals (bad_config naming the setting,
#     not_enabled, busy, unknown_outcome) are passed on with their sentence;
#   - the server's log holds no secret this proof sent.
# Prints one row per case; exits 1 when a row fails.
. "$(dirname "${BASH_SOURCE[0]}")/stand-ins.bash"
standins_up "${1:?usage: auth.sh IMAGE}" || { echo "auth.sh: the image or a stand-in did not start" >&2; exit 1; }

# Project A with its Auth service on and a marked service_role key; B with Auth off.
sed -i -e "0,/\"generation\": 1/s//\"services\": {\"auth\": true}, &/" \
  -e 's/"anon_key": "spmark-anon-alpha"/&, "service_role_key": "spmark-service-alpha"/' "$T/table.json"
[ "$(grep -c '"services": {"auth": true}' "$T/table.json")" = 1 ] && [ "$(grep -c spmark-service-alpha "$T/table.json")" = 1 ] ||
  { echo "auth.sh: the stand-in's table has another form" >&2; exit 1; }
cp "$T/table.json" "$T/table.good"
# project A's control plane refusing every change busy, or answering it unknown_outcome
for r in busy unknown_outcome; do
  sed "s/\"keys\": {\"anon_key\": \"spmark-anon-alpha\"/\"auth_refusal\": \"$r\", &/" "$T/table.good" >"$T/table.$r"
  [ "$(grep -c "\"auth_refusal\": \"$r\"" "$T/table.$r")" = 1 ] || { echo "auth.sh: the stand-in's table has another form" >&2; exit 1; }
done
socket || { echo "auth.sh: the control plane's stand-in did not restart" >&2; exit 1; }

SECRET=spmarkAuthSecret-0123456789
CONFIG=/api/platform/auth/$A/config
asks() { grep -c "\"path\":\"$1\"" "$T/sock/dash.sock.log"; } # asks PATH — the control plane's own count
# send METHOD PATH TOKEN [BODY] — prints "<status> <code>"; the body in $T/b
send() {
  local s
  s=$(curl -s --path-as-is -m 30 -o "$T/b" -w '%{http_code}' -X "$1" "$U$2" -H "X-Supapace-Assertion: $3" \
    ${4:+-H 'Content-Type: application/json' --data-binary "$4"})
  printf '%s %s' "$s" "$(sed -n 's/^{"code":"\([a-z_]*\)","message":".*"}$/\1/p' "$T/b")"
}
leaks() { grep -c -F -e "$SECRET" -e spmark-service- "$T/b"; }

echo '| # | case | answer | |'
echo '|---|---|---|---|'

# --- 1. the user actions
USER=/api/platform/auth/$A/users/0b7c3f62-6e43-4f7a-9d2e-2b8e8c1d9a10
t0=$(asks /v1/token)
check 1.1 "a read_only member creates a user: refused" \
  "$(send POST /api/platform/auth/$A/users "$(tok $A ra read_only token)" '{"email":"a@example.test","password":"x"}')" "403 read_only"
check 1.2 "a read_only member deletes a user: refused" "$(send DELETE "$USER" "$(tok $A ra read_only token)")" "403 read_only"
check 1.3 "a read_only member bans a user: refused" \
  "$(send PATCH "$USER" "$(tok $A ra read_only token)" '{"ban_duration":"24h"}')" "403 read_only"
for r in invite magiclink recover; do
  check "1.4-$r" "a read_only member's $r: refused" \
    "$(send POST /api/platform/auth/$A/$r "$(tok $A ra read_only token)" '{"email":"a@example.test"}')" "403 read_only"
done
check 1.5 "an owner of a project with Auth off creates a user: refused" \
  "$(send POST /api/platform/auth/$B/users "$(tok $B ob owner token)" '{"email":"a@example.test","password":"x"}')" "409 no_service"
check 1.6 "tokens asked of the control plane for the refused actions" "$(($(asks /v1/token) - t0))" 0
# the proof has no Auth server: the token is asked for and the request fails to reach it
s=$(send POST /api/platform/auth/$A/users "$(tok $A da developer token)" '{"email":"a@example.test","password":"x"}')
check 1.7 "a developer creates a user: one token asked, Auth not reached, the token in no answer" \
  "$s $(leaks) $(($(asks /v1/token) - t0))" "502 auth_unreachable 0 1"

# --- 2. a change of the settings, refused before it is sent
c0=$(asks /v1/auth-config)
BODY="{\"SITE_URL\":\"https://app.example.test\",\"SMTP_PASS\":\"$SECRET\"}"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner)" "$BODY")
check 2.1 "an owner without the purpose: refused" "$s $(leaks)" "403 not_allowed 0"
s=$(send PATCH "$CONFIG" "$(tok $A da developer token)" "$BODY")
check 2.2 "a developer under the purpose token: refused" "$s $(leaks)" "403 not_allowed 0"
s=$(send PATCH "$CONFIG" "$(tok $A ra read_only authcfg)" "$BODY")
check 2.3 "a read_only member under the purpose authcfg: refused" "$s $(leaks)" "403 not_allowed 0"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" "{\"URI_ALLOW_LIST\":\"$(printf '%070000d' 0)\"}")
check 2.4 "a body over 64 KiB: refused" "$s" "413 body_too_large"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" "[\"$SECRET\"]")
check 2.5 "a body of another form: refused" "$s $(leaks)" "400 bad_request 0"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" "{\"HOOK_SEND_EMAIL_SECRETS\":\"$SECRET\"}")
check 2.6 "a setting the platform does not manage: refused by its name" \
  "$s $(grep -c 'HOOK_SEND_EMAIL_SECRETS is not available on this platform' "$T/b") $(leaks)" "400 bad_config 1 0"
check 2.7 "changes sent to the control plane for the refused requests" "$(($(asks /v1/auth-config) - c0))" 0

# --- 3. against a control plane that answers the Auth settings
for role in oa:owner da:developer ra:read_only; do
  s=$(send GET "$CONFIG" "$(tok $A "${role%%:*}" "${role#*:}")")
  check "3.1-${role#*:}" "a read as ${role#*:}: answered, every secret null" \
    "${s% } $(grep -c '"SMTP_PASS":null' "$T/b") $(grep -o '"EXTERNAL_[A-Z_]*_SECRET":"' "$T/b" | wc -l)" "200 1 0"
done
c0=$(asks /v1/auth-config)
# each change answered is the change sent and a read of the settings after it
s=$(send PATCH "$CONFIG" "$(tok $A da developer authcfg)" "$BODY")
check 3.2 "a developer under the purpose authcfg: sent once, answered without the secret" \
  "${s% } $(leaks) $(grep -c '"secrets_set":\[[^]]*"SMTP_PASS"' "$T/b") $(($(asks /v1/auth-config) - c0))" "200 0 1 2"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" '{"SMTP_PASS":""}')
check 3.3 "a secret sent empty: kept, nothing sent, the settings read" "${s% } $(($(asks /v1/auth-config) - c0))" "200 3"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" '{"SMTP_PORT":25}')
check 3.4 "a value the control plane refuses: its sentence, naming the setting" \
  "$s $(grep -c 'The setting SMTP_PORT must be 465 or 587' "$T/b")" "400 bad_config 1"
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" '{"EXTERNAL_GOOGLE_ENABLED":true,"EXTERNAL_GOOGLE_CLIENT_ID":"id"}')
check 3.5 "a provider switched on without its secret: refused, naming the secret" \
  "$s $(grep -c 'EXTERNAL_GOOGLE_SECRET' "$T/b")" "400 bad_config 1"
check 3.6 "a read of a project with Auth off" "$(send GET /api/platform/auth/$B/config "$(tok $B ob owner)")" "409 not_enabled"
cp "$T/table.busy" "$T/table.json"
socket
check 3.7 "a change while another operation runs" "$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" "$BODY")" "409 busy"
cp "$T/table.unknown_outcome" "$T/table.json"
socket
s=$(send PATCH "$CONFIG" "$(tok $A oa owner authcfg)" "$BODY")
check 3.8 "a change the control plane could not confirm: told so" \
  "$s $(grep -c 'may or may not have been saved' "$T/b") $(leaks)" "503 unknown_outcome 1 0"
cp "$T/table.good" "$T/table.json"
socket

# --- 4. the server's log
docker logs "$PREFIX-studio" >"$T/log" 2>&1
check 4.1 "the server's log has lines (control)" "$([ "$(wc -l <"$T/log")" -gt 0 ] && echo yes || echo none)" yes
check 4.2 "lines of it with the secret this proof sent" "$(grep -c -F "$SECRET" "$T/log")" 0

finish
