# C18 — separate analyst classifications (candidate)

The trusted local OS owner may label an existing observed flow with an explicitly supplied classification: benign, suspicious, confirmed_attack or unknown. These are analyst assertions, never detector verdicts or automatic training labels. C17 supplies exact observed source provenance from a verified snapshot. The label request is closed: flow_id, classification and previous_label_id only. An operation-scoped one-use label-write grant is required; list uses a separate label-read grant. The owner UID is recorded by the service, not accepted from input.

A separate private directory contains a bounded append-only logical event history in labels.json, published atomically using the existing private filesystem port and a separate nonblocking writer lock. No write to observation, feature, inference or split metadata occurs. Each event includes its exact source reference, previous event ID, per-flow previous label ID, sequence, local analyst UID and content hash. Revisions require an explicit compare-and-set previous label ID; retrying the same operation and request replays without a duplicate. Changing an existing operation fails. The current label is a projection over the history; prior events remain. Max 256 events/512 KiB. No arbitrary note, SQL, pathname or train/test field is accepted. The label directory must be disjoint from the observation root; protect it as owner-only. Reads validate all events and current source references. Incomplete private stages are recovered without acknowledging an unpublished label. A missing journal with no published events is empty; hashes cannot prove against deletion or malicious same-UID rewriting. Physical power-loss and restore remain later gates.

```sh
mkdir -m 700 /private/labels
uv run --frozen python -m flowweft.importers.identity_batch label-record --store /private/store --workspace ws-c04-synthetic --labels /private/labels --label-operation review-1 --flow-id <existing-flow-id> --classification suspicious
uv run --frozen python -m flowweft.importers.identity_batch label-list --store /private/store --workspace ws-c04-synthetic --labels /private/labels
# For a revision, use a new operation and --previous-label-id <current-label-id>.
```

C18 does not implement a training/test split store or permit editing one. The tests preserve actual observed manifest/blob bytes and an independent split sentinel, compare baseline inference before/after label writes, and cover real process kill, retry, corruption, permission, limits, stale revision and fresh CLI reads. The scope is local engine CLI; C19 owns the private HTTP API. Exact C18 CI and C17 final merge remain required.
