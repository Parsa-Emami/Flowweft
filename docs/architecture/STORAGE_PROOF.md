# C05 — recoverable local authoritative writes (candidate)

## Boundary and guarantees

Linux, private owner-provisioned directory (0700), one local writer using nonblocking flock, file/directory fsync and same-directory atomic rename. The only authoritative publication is manifest.json v1. Source bytes and canonical typed descriptor/result bytes are immutable SHA-256-addressed blobs. The manifest atomically records the job's committed state, stable operation ID, batch ID, byte sizes/hashes and revision. A reply is returned only after manifest rename and directory sync. Duplicate operation with identical bytes returns the original revision, with changed bytes fails; a different operation cannot overwrite an existing batch ID. All data is bounded (16 MiB source, 12 MiB result, 512 KiB manifest, 128 operations, 128 MiB referenced bytes). The adapter revalidates source digests, typed result lineage and row accounting; it does not parse source traffic or prove the caller's proposed observations were extracted from it.

Recovery takes the same lock, checks all referenced bytes and their typed relationships, fails closed for corruption/missing references, and removes only strictly named unreferenced managed files after verifying their ownership/type. It never deletes referenced blobs. Missing manifest with existing published blobs is a corruption failure, not a reset. A kill before publication keeps the previous revision visible; after publication the result may be committed even if the caller received no acknowledgement. Retry the same operation with a fresh grant to resolve that ambiguity. File-system crash semantics are limited to the tested Linux profile; process SIGKILL is not a power-loss simulation.

## Authorization boundary

This is an internal port, not an HTTP write API. A trusted local owner process creates a LocalAuthority, issues a short-lived one-use opaque capability bound to workspace, operation and action; the adapter consumes it before opening storage. Missing, forged, expired, replayed, wrong-scope grants and unavailable authority fail. A process running as the same UID is trusted; this does not implement multi-user authentication, account identity, or hostile same-UID isolation. No HTTP header can issue a grant. The root is a trusted operator-selected path (not accepted from a browser or upload); final root and file names are opened without following symlinks and regular private owner files with one link are required. The operator must also control ancestor directories. No public storage mutation route is enabled; C04 browser validation remains read-only with respect to storage.

## Actual local synthetic workflow

Run after the pinned setup, using a new private demo directory:

```sh
mkdir -p -m 700 .local-data
mkdir -m 700 .local-data/demo
uv run --frozen python -m flowweft.storage.demo commit --root .local-data/demo
uv run --frozen python -m flowweft.storage.demo recover --root .local-data/demo
uv run --frozen python -m flowweft.storage.demo commit --root .local-data/demo
uv run --frozen python -m pytest tests/test_storage.py
```

Use a directory outside the repository or under ignored .local-data/ for retained test data. The demo uses only repository CC0 fixtures, not user uploads. Expected receipts are committed revision 1, recovered revision 1, and replayed revision 1. No inferred labels are admitted into observations.

Regression coverage includes real file writes, actual process SIGKILL before/after atomic publication, fresh process CLI replay, lock contention, missing/modified data, identity/scope failures, permission and symlink rejection. Disk-full is deterministic ENOSPC fault injection at the publication boundary on a real filesystem, not an actual exhausted device; physical disk exhaustion and power-loss acceptance remain open. C05 candidate is not verified until CI and required security/recovery acceptance evidence are collected. Storage of Parquet partitions, parsing, authentication for browser operations and full restore remain later stages. No database schema, migrations, .env or Dockerfile changes.

## C05 acceptance closure probe

The historical C05 PR ran 45 Python tests (including all 16 storage cases), three browser tests and a real clean clone successfully. See [web-foundation run 49477732145](https://github.com/Parsa-Emami/Flowweft/actions/runs/49477732145). This is not evidence of kernel ENOSPC. A dedicated CI step now mounts an isolated 2 MiB tmpfs and fills only that mount, exercises actual kernel ENOSPC during a second commit, checks the prior revision, releases space, recovers, retries and replays. The probe refuses non-tmpfs/non-mount/oversized/nonempty roots. The new source must pass the probe before C05 can be considered for acceptance. No physical-device power-loss or authenticated browser mutation is claimed.


## Explicit owner-authorized browser demonstration (acceptance candidate)

The default engine has no configured write root. The new fixed POST /api/v1/storage/demo/commit route can only commit the built-in CC0 synthetic C05 batch when the owner explicitly provisions two absolute private directories and a short-lived one-use grant. It cannot accept arbitrary uploads, paths, workspace IDs, operation IDs, descriptors, results, forwarded identity headers or a browser-issued grant. The trusted local process mints a random 256-bit token, stores only its hash with expiry, operation/workspace and store inode binding in a private directory, and hands the token to the owner via the terminal. Linux flock serializes grant consumption; unlink plus directory fsync occurs before the store write. A lost ACK requires a new grant; the fixed operation returns the original revision. Revocation removes an unconsumed grant. A restart cannot restore a consumed grant. The same UID is the trust boundary, not multi-user authentication.

```sh
mkdir -m 700 /absolute/private/flowweft-store /absolute/private/flowweft-grants
FLOWWEFT_DEMO_ROOT=/absolute/private/flowweft-store FLOWWEFT_DEMO_GRANTS=/absolute/private/flowweft-grants npm start
# In a separate trusted terminal:
uv run --frozen python -m flowweft.storage.browser_demo grant --store /absolute/private/flowweft-store --grants /absolute/private/flowweft-grants
# Paste the grant into the local workspace's password input, then explicitly commit.
uv run --frozen python -m flowweft.storage.browser_demo revoke --store /absolute/private/flowweft-store --grants /absolute/private/flowweft-grants
```

The grant expires in 120 seconds, is not included in receipts or persisted by the UI, and is consumed before any write. The web proxy checks same-origin POST and a 256-byte body cap. The engine validates origin, JSON, scope and the grant provider; request headers alone are not credentials. The demo does not provide a general browser upload-to-authority path (later phases), public hosting, TLS, physical-device power-loss proof, or hostile same-UID isolation. Tests cover actual ASGI and browser write, restart-safe replay, forged/expired/revoked/wrong-store grants, scope/path/origin rejection, private grant file checks and unchanged authority on failures. Formal acceptance is still gated on exact source CI and review.
