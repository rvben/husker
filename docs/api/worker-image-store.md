# Worker boot-bundle image store API

Husker daemons advertise the Fleet worker image contract v1 with
`capabilities.images: 1` on `GET /v1/health` and these OpenAPI paths:

- `GET /v1/images?cursor=<digest>&limit=<1..=1000>`: paged cached-image
  inventory in ascending digest order (`images`, `next_cursor`, `total`).
- `GET /v1/image-policies`: configured trust policy names only.
- `POST /v1/images/ensure`: idempotently pull/verify a digest-pinned
  `oci://registry/repo@sha256:<hex>` or `https://origin/path@sha256:<hex>`
  reference. Returns `200` present, `202` pulling/verifying, or the shared
  application image error envelope (`{"error":{"code","retryable"}}` with
  optional `state` and `image`) at `400`/`422`/`429`/`507`.
- `GET /v1/images/{digest}`: stored record or `404`.
- `POST /v1/images/prune`: dry-run by default; removes only unused, aged-out
  images outside `keep` and reports in-use skips.
- `POST /v1/vms`: accepts `image_digest` and optional `trust_policy` without
  host boot paths; missing images answer `409 image_not_present` and
  unverified policies `422 image_policy_unverified` in the image error
  envelope.

The legacy catalog list moved to `GET /v1/images/catalog` because
`GET /v1/images` is now the worker image inventory; catalog get/delete are
also available under `/v1/images/catalog/{name}` (the old
`/v1/images/{name}` get-by-name and delete routes remain as compatibility
aliases). The CLI falls back to the old listing route when talking to an older
daemon. This is a breaking change for clients that decoded `GET /v1/images` as
an array, announced with a `BREAKING CHANGE` commit footer and OpenAPI API
version `0.2.0`. By default pulls are denied until `allowed_registries`,
`allowed_https_origins` or `allow_public_pulls` opt in; loopback targets need
an explicit allowlist entry or `allow_loopback_pulls = true`. The v1 OCI layer media type is plain
uncompressed `application/vnd.husker.boot-bundle.v1.tar` (the deterministic tar
decision in the contract); zstd-compressed layers are not accepted in v1.
Trust roots, registry
credentials, URL/redirect allowlists and store limits are configured locally
under `[image_store]` in the daemon config.
