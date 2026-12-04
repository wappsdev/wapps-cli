#!/usr/bin/env bash
# Checks a gate escrow bucket from the outside, with the escrow application key:
#   1. the newest escrow object exists (the Worker is really writing),
#   2. that object is under Object Lock (mode and retain-until are present and in the future),
#   3. deleting that object version is REFUSED.
# Step 3 runs only after step 2 proves the lock, so a misconfigured bucket never loses an object.
# Owner command; the key reaches the script through `wapps secrets exec`, never through argv:
#
#   wapps secrets exec --project backblaze/wapps -- tools/check-escrow.sh staging
#   wapps secrets exec --project backblaze/wapps -- tools/check-escrow.sh prod
#
# Needs the aws CLI. Prints object names and times, never key values.
# Exit 0 = lock proven and delete refused. 1 = delete not refused (alarm). 2 = cannot check.
set -euo pipefail

env_name=${1:?usage: check-escrow.sh staging|prod}
here=$(cd "$(dirname "$0")" && pwd)
case "$env_name" in
  staging) id_var=B2_STAGING_KEY_ID; key_var=B2_STAGING_APP_KEY; config=$here/../worker/wrangler.staging.jsonc ;;
  prod)    id_var=B2_KEY_ID;         key_var=B2_APP_KEY;         config=$here/../worker/wrangler.jsonc ;;
  *) echo "unknown environment: $env_name" >&2; exit 2 ;;
esac

[[ -n ${!id_var:-} && -n ${!key_var:-} ]] || {
  echo "$id_var / $key_var are not in the environment; run this inside: wapps secrets exec --project backblaze/wapps -- $0 $env_name" >&2
  exit 2
}

# The Worker's own settings are the single source for endpoint, region and bucket.
var() { sed -n "s|^[[:space:]]*\"$1\":[[:space:]]*\"\([^\"]*\)\".*|\1|p" "$config" | head -n1; }
endpoint=$(var B2_ENDPOINT); region=$(var B2_REGION); bucket=$(var B2_BUCKET)
[[ -n $endpoint && -n $region && -n $bucket ]] || { echo "B2_ENDPOINT / B2_REGION / B2_BUCKET are empty in $(basename "$config"); escrow is off for $env_name" >&2; exit 2; }

export AWS_ACCESS_KEY_ID=${!id_var} AWS_SECRET_ACCESS_KEY=${!key_var} AWS_DEFAULT_REGION=$region
export AWS_EC2_METADATA_DISABLED=true AWS_PAGER="" AWS_REQUEST_CHECKSUM_CALCULATION=when_required
s3api() { aws s3api --endpoint-url "https://$endpoint" "$@"; }

echo "bucket: $bucket ($endpoint)"

# 1. Newest object by LastModified. list-object-versions needs the listFiles capability.
# One line per page ("None" for an empty page); the newest of the pages wins.
pages=$(s3api list-object-versions --bucket "$bucket" --page-size 1000 \
  --query 'sort_by(Versions || `[]`, &LastModified)[-1].[Key, VersionId, LastModified]' --output text 2>&1) || {
  echo "cannot list the bucket (the key needs listFiles): $(printf %s "$pages" | tail -n1)" >&2
  exit 2
}
newest=$(printf '%s\n' "$pages" | grep -v '^None' | sort -t$'\t' -k3 | tail -n1 || true)
if [[ -z $newest || $newest == None* ]]; then
  echo "bucket is empty: no escrow object yet (no commit since escrow went on?)" >&2
  exit 2
fi
IFS=$'\t' read -r key version modified <<<"$newest"
echo "newest object: $key"
echo "  version:  $version"
echo "  modified: $modified"

# 2. The lock must be on the object itself (bucket default retention is applied at upload).
head=$(s3api head-object --bucket "$bucket" --key "$key" --version-id "$version" \
  --query '[ObjectLockMode, ObjectLockRetainUntilDate]' --output text 2>&1) || {
  echo "cannot read the object's lock (the key needs readFiles): $(printf %s "$head" | tail -n1)" >&2
  exit 2
}
IFS=$'\t' read -r mode until <<<"$head"
if [[ -z $mode || $mode == None || -z $until || $until == None ]]; then
  echo "NOT LOCKED: the object has no Object Lock mode or retain-until." >&2
  echo "Set a default retention on the bucket (Backblaze console: bucket > Object Lock). Delete test skipped." >&2
  exit 2
fi
echo "  lock:     $mode until $until"
if [[ $(date -u +%Y-%m-%dT%H:%M:%S) > ${until%%.*} ]]; then
  echo "the retention has already expired; delete test skipped" >&2
  exit 2
fi

# 3. Delete of that exact version, without any bypass flag, must fail.
if out=$(s3api delete-object --bucket "$bucket" --key "$key" --version-id "$version" 2>&1); then
  echo "FAIL: the delete of a locked object version SUCCEEDED. The escrow is not append-only." >&2
  exit 1
fi
echo "PASS: delete refused: $(printf %s "$out" | tail -n1)"
