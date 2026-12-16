# C19 — private read API (candidate)

The engine exposes one opt-in POST /api/v1/private/read route through the existing same-origin loopback web proxy. It accepts exactly {"grant":"..."}; no client workspace, SQL, file path, object selector, query string or pagination override. The trusted local owner provisions separate private absolute store/grant roots and a single workspace via process environment FLOWWEFT_PRIVATE_ROOT, FLOWWEFT_PRIVATE_GRANTS and FLOWWEFT_PRIVATE_WORKSPACE (no .env file). The local CLI issues a random 256-bit one-use grant for exactly one view, revision, page and optional batch or detector window. Grants bind both directory identities, workspace and scope, expire in 120 seconds, are stored only as hashes plus scope, and are durably consumed before data access. Revocation removes the grant; no HTTP issuer. One outstanding grant per grant directory. Local OS owner is the trust boundary, not a multi-user identity system.

Views: batches (metadata page), batch (one exact batch), summary (real C14 DuckDB aggregate), findings (real C16/C17 inference page with exact finding source references). Each result binds the committed revision; a changed revision rejects rather than mixing pages. Offset 0..1000, limit 1..50, batch/summary exactly one item. A new owner grant is necessary for each next page. Missing data, unauthorized scope, corrupt storage, unavailable providers and stale revision fail explicitly. No raw observed payloads or classification edits are exposed. Findings are statistical inference, not confirmed attack labels. Existing limits remain; only one API execution per process at a time, performed off the event loop. Native decode deadlines are cooperative; no hard real-time guarantee. HTTP responses are no-store; browser clears token and previous result on submission. Owner-only provisioning; no remote hosting or general multi-user security claim.

```sh
mkdir -m 700 /private/api-grants
export FLOWWEFT_PRIVATE_ROOT=/private/store
export FLOWWEFT_PRIVATE_GRANTS=/private/api-grants
export FLOWWEFT_PRIVATE_WORKSPACE=ws-c04-synthetic
npm start
# Separate terminal as the same local owner:
uv run --frozen python -m flowweft.http.api grant --store /private/store --grants /private/api-grants --workspace ws-c04-synthetic --view batches --revision 1 --limit 10
# Paste grant in the Private committed data panel. Mint another for the next page.
```

Tests exercise actual ASGI requests, C12 partitions/C14 and C17, wrong object/workspace, malformed scope, replay, expiry, revocation, stale revision, provider and storage errors, and real browser -> proxy -> engine. C18 acceptance evidence is present; final merge and exact C19 CI remain necessary.
