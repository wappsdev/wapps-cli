#!/usr/bin/env bash
# Binds the escrow application key to a gate Worker as the Worker secrets B2_KEY_ID and B2_APP_KEY.
# Owner command: run it from the repo root, inside `wapps secrets exec` on the shared id, so the
# values never reach the terminal:
#
#   wapps secrets exec --project backblaze/wapps -- tools/bind-escrow-secrets.sh staging
#   wapps secrets exec --project backblaze/wapps -- tools/bind-escrow-secrets.sh prod
#
# Store keys: staging reads B2_STAGING_KEY_ID / B2_STAGING_APP_KEY; prod reads B2_KEY_ID / B2_APP_KEY.
# This only sets the secrets. It does not deploy: a Worker secret takes effect at once, but
# B2_ENDPOINT / B2_REGION / B2_BUCKET are vars and need `wrangler deploy` with the same config.
set -euo pipefail

env_name=${1:?usage: bind-escrow-secrets.sh staging|prod}
case "$env_name" in
  staging) id_var=B2_STAGING_KEY_ID; key_var=B2_STAGING_APP_KEY; config=wrangler.staging.jsonc ;;
  prod)    id_var=B2_KEY_ID;         key_var=B2_APP_KEY;         config=wrangler.jsonc ;;
  *) echo "unknown environment: $env_name" >&2; exit 2 ;;
esac

[[ -n ${!id_var:-} && -n ${!key_var:-} ]] || {
  echo "$id_var / $key_var are not in the environment; run this inside: wapps secrets exec --project backblaze/wapps -- $0 $env_name" >&2
  exit 2
}

cd "$(dirname "$0")/../worker"
# The value goes through stdin only: never into argv, never into the output.
printf %s "${!id_var}"  | npx wrangler secret put B2_KEY_ID  --config "$config"
printf %s "${!key_var}" | npx wrangler secret put B2_APP_KEY --config "$config"
