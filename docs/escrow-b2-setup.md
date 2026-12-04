# Gate escrow on Backblaze B2: setup

The gate Worker (`worker/src/escrow.ts`) copies every accepted commit to a B2 bucket over the S3 API.
It is off until `B2_ENDPOINT`, `B2_REGION`, `B2_BUCKET` (vars) and `B2_KEY_ID`, `B2_APP_KEY` (Worker
secrets) are all set. SPEC: git-free spec §9.2 (vaulter-workspace/docs/plans).

## What the Worker does on the wire

- SigV4, path-style `https://<endpoint>/<bucket>/<key>`, region = `B2_REGION`.
- `PUT` with `x-amz-content-sha256` and `content-type` only. It sends NO `x-amz-object-lock-*` header.
  The lock therefore comes ONLY from the bucket's default retention. A bucket without a default
  retention accepts every write and protects nothing.
- `HEAD` (GC "is this blob in escrow?" and tofu-state replication skip). It needs `readFiles`.
- No `GET`, no `LIST`, no `DELETE`. Object keys: `secrets/...`, `trust/...`, `pointer-events/...`,
  `audit/segments/<seq>.json`, `audit/anchors/<date>.json`, `tofu-state/...`, `tofu-state-events/...`.
  There is no key prefix setting, so staging and prod need separate buckets.

## Buckets and keys

| | staging | prod |
|---|---|---|
| Bucket | `wapps-gate-escrow-staging` | `wapps-gate-escrow-prod` |
| Object Lock | on at creation | on at creation |
| Default retention | Governance, 1 day | Governance, 365 days (Compliance after the first drill) |
| Store keys (`backblaze/wapps`) | `B2_STAGING_KEY_ID`, `B2_STAGING_APP_KEY` | `B2_KEY_ID`, `B2_APP_KEY` |

Each key is restricted to its own bucket. Capabilities the Worker needs: `writeFiles` and `readFiles`.
`check-escrow.sh` also needs `listFiles`. Nothing needs `deleteFiles` or `bypassGovernance`.

## Commands

    wapps secrets exec --project backblaze/wapps -- tools/bind-escrow-secrets.sh staging
    (cd worker && npx wrangler deploy --config wrangler.staging.jsonc)
    wapps secrets exec --project backblaze/wapps -- tools/check-escrow.sh staging

Run `check-escrow.sh` after the first real commit on that Worker.
