# C24 candidate: terminal workspace retention

C17 lineage and C22 report history require continuous immutable revisions. To avoid renumbering or allowing expired input replay, v1 retention retires the entire local workspace epoch, not a subset of batches. The owner chooses a deadline in UTC Unix seconds and supplies the exact prior revision. There is no default expiry, automatic timer or public delete route.

`python -m flowweft.storage.retention expire --store PRIVATE_STORE --workspace WORKSPACE --operation UNIQUE_OPERATION --expected-revision N --expires-at UNIX_SECONDS --confirm-retirement`

This destructive command is for an explicitly authorized owner only. Check independent copies, reports, job checkpoints, labels, backups and legal holds beforehand. It is not executed during deployment or startup. Normal queries and writes reject the terminal manifest with WORKSPACE_RETIRED. The workspace cannot be reopened for imports; create a new workspace epoch instead. Existing external C22/C23 exports and other roots are outside this port and not erased or revoked. Unlink is not forensic secure erase.

Under the shared writer lock, validate all current references, build an audit-only terminal manifest v3, stage and fsync, atomic replace, fsync directory, then unlink only private blob/stage files and fsync. A crash before replace leaves the prior authoritative manifest; after replace no old reads are served. Recovery first fsyncs the terminal authority before removing remaining blobs. A receipt is returned only after cleanup and contains the prior revision, manifest digest, operation and deadline, counts and bytes, but no observed or inferred rows. Identical retry returns the same receipt; conflicting requests fail. `recover --store PRIVATE_STORE --workspace WORKSPACE` resumes retirement. Do not roll back by restoring an older manifest. The audit is local-owner trust, not independently signed.

No database schema, migration, environment, Docker or dependency changes. Per-batch expiration, cross-root coordinated deletion and real filesystem quota validation remain outside this candidate. Exact CI and prerequisite verification pending.
