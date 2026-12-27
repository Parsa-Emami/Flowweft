# Local FlowWeft trust boundaries

Scope covers a single owner running the loopback web application and Python
engine on Linux. A private workspace contains sensitive addresses, source
metadata, stored observations, labels and reports. Keep the store, grant
directory, label directory and signing material private to the OS user.
A local process running as that user can already read their files. This
profile offers no isolation from that process, a compromised browser or a
machine administrator. Do not expose it as a shared or Internet service.

## Authority and data flow

1. **Browser to gateway.** The gateway serves an allowlist of files and
   operations, limits the host to loopback and accepts a configured engine
   only on IPv4 loopback. Its policy forbids third-party scripts, framing
   and form submission. Client configuration cannot enable a private store.
   Treat source fields as text, even when a column name looks like markup.
2. **Preview to engine.** A workspace name, source digest, mapping or
   plausible row is a data claim. None confers write or read authority.
   Bound the request and validate the mapping, format and bytes before
   displaying a result. Previews must not commit data. Keep temporary
   uploads separate from immutable storage and release them on failure.
3. **Owner to private views.** The local owner selects the store and grants
   directory outside the browser. The browser supplies only a one-use grant.
   It cannot choose a path, provider, query, scope or label binding. Check
   the directory bindings, workspace, time window and revocation state.
   A successful consumption precedes the read, so even a later read failure
   can require a fresh grant. An origin check alone cannot authorize a read.
   The synthetic commit route has a separate grant and a fixed demo batch.
4. **Provider to UI.** The committed manifest selects immutable partitions.
   Validate them before computing derived results. Refuse stale revisions,
   unavailable providers and corrupt data without returning private rows.
   Keep observations, statistical findings and human interpretation distinct.
   Clear expired results and do not echo grant bytes in diagnostics.
5. **Owner tools.** Jobs, labels, retention and export run under separate
   local operations. Use explicit owner scopes, separate directories and
   revision checks. A report import must establish its source, signer,
   freshness and replay state. Share only the intended privacy projection.

## Response to a failed check

Stop use of the affected private operation, revoke outstanding grants and
retain the current committed snapshot for diagnosis. Inspect error codes
without copying private data into tickets. Restore read access only after
the relevant [regressions](../../tests/release/security-matrix.md) and the
original positive workflow pass on a separate synthetic workspace.
Do not replace a newer manifest with an older backup.

These checks cover application behavior. They do not certify the host,
browser extensions, real user data or a network deployment. Capacity and
the full clean-host workflow remain separate acceptance steps.
