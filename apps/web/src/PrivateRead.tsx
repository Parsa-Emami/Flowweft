import { useEffect, useRef, useState } from 'react';
import { Flows, validReview, type ReviewPage } from './pages/Flows';

type Row = Record<string, unknown>;
type Page = { view: string; data_kind: string; revision: number; workspace_id: string;
  total: number; offset: number; limit: number; next_offset: number | null; items: Row[] };

function record(value: unknown): value is Row { return !!value && typeof value === 'object' && !Array.isArray(value); }
function integer(value: unknown): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0; }
function decimal(value: unknown): value is string { return typeof value === 'string' && /^\d{1,32}$/.test(value); }
function hash(value: unknown): value is string { return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value); }
function validPage(value: unknown): value is Page {
  if (!record(value) || value.schema_version !== 1 || value.kind !== 'private-api-receipt' ||
      value.committed !== false || typeof value.workspace_id !== 'string' ||
      !integer(value.revision) || value.revision < 1 || !integer(value.total) || value.total > 1000 ||
      !integer(value.offset) || value.offset > value.total || !integer(value.limit) ||
      value.limit < 1 || value.limit > 50 || !Array.isArray(value.items) ||
      value.items.length !== Math.min(value.limit, value.total - value.offset) ||
      value.next_offset !== (value.offset + value.limit < value.total ? value.offset + value.limit : null)) return false;
  const view = value.view;
  return value.items.every(item => {
    if (!record(item)) return false;
    if (view === 'batches' || view === 'batch') return value.data_kind === 'observed-batch-metadata' &&
      typeof item.batch_id === 'string' && integer(item.revision) && hash(item.source_sha256) &&
      (item.partition_id === null || hash(item.partition_id)) &&
      (item.observed_rows === null || integer(item.observed_rows));
    if (view === 'summary') return value.data_kind === 'observed-summary' &&
      integer(item.flow_count) && decimal(item.orig_bytes) && decimal(item.resp_bytes);
    if (view === 'findings') return value.data_kind === 'statistical-inference' &&
      item.kind === 'statistical-anomaly' && hash(item.inference_id) && hash(item.flow_id) &&
      typeof item.event_time_utc === 'string' && decimal(item.observed_measurement) &&
      record(item.threshold) && decimal(item.threshold.numerator) && decimal(item.threshold.denominator);
    return false;
  }) && ['batch','batches','summary','findings'].includes(String(view)) &&
    ((view === 'summary' && value.data_kind === 'observed-summary') ||
     (view === 'findings' && value.data_kind === 'statistical-inference') ||
     ((view === 'batch' || view === 'batches') && value.data_kind === 'observed-batch-metadata'));
}

export function PrivateRead({ available }: { available: boolean }) {
  const grant = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [page, setPage] = useState<Page | ReviewPage | null>(null);
  const controller = useRef<AbortController | null>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current++; controller.current?.abort(); }, []);
  function cancel() { generation.current++; controller.current?.abort(); controller.current = null; active.current = false; setBusy(false); setPage(null); setError('CANCELLED — use a fresh owner grant.'); }
  const [error, setError] = useState('');
  async function submit() {
    if (active.current || !grant.current || !available) return;
    const token = grant.current.value;
    grant.current.value = ''; setPage(null); setError('');
    if (!hash(token)) { setError('ACCESS_DENIED'); return; }
    active.current = true; setBusy(true);
    const id = ++generation.current;
    const abort = new AbortController(); controller.current = abort;
    const timer = setTimeout(() => abort.abort(), 15000);
    try {
      const response = await fetch('/api/v1/private/read', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({grant: token}), cache: 'no-store', credentials: 'omit',
        signal: abort.signal
      });
      const value: unknown = await response.json();
      if (id !== generation.current) return;
      if (response.ok && (validPage(value) || validReview(value))) setPage(value);
      else if (!response.ok && record(value) && value.kind === 'private-api-error' &&
        typeof value.error_code === 'string' && /^[A-Z_]{1,64}$/.test(value.error_code)) setError(value.error_code);
      else throw new Error('invalid receipt');
    } catch { if (id === generation.current) setError(abort.signal.aborted ? 'TIME_LIMIT_EXCEEDED — use a fresh owner grant.' : 'ENGINE_UNAVAILABLE — use a fresh owner grant.'); }
    finally { clearTimeout(timer); if (id === generation.current) { controller.current = null; active.current = false; setBusy(false); } }
  }
  return <section className="panel" aria-label="Private committed data">
    <div className="eyebrow">C19 · local owner only</div>
    <h2>Read authorized committed data</h2>
    <p>Disabled until the local owner provisions a private store and issues a single-use grant for a specific view and page. No SQL, path or workspace selection is accepted here.</p>
    <label>Private read grant<input type="password" ref={grant} aria-label="Private read grant"
      autoComplete="off" spellCheck={false} maxLength={64}/></label>
    <button type="button" disabled={!available || busy} onClick={() => { void submit(); }}>Read authorized page</button>
    {!available && <p>Local engine unavailable — private review requires the local engine.</p>}
    {busy && <button type="button" onClick={cancel}>Cancel private read</button>}
    {error && <p role="alert" className="error">{error}</p>}
    {page && <div className="preview">
      <p role="status">Revision {page.revision} · {page.items.length} of {page.total} {page.data_kind === 'statistical-inference' ? 'statistical findings' : 'observed records'}</p>
      {page.view === 'findings' && <p>Statistical anomalies are not confirmed attacks.</p>}
      {validReview(page) ? <Flows page={page}/> : <ul>{page.items.map((row, i) => <li key={i}>
        {page.view === 'summary' ? <span>{String(row.flow_count)} flows · {String(row.orig_bytes)} origin bytes · {String(row.resp_bytes)} response bytes</span>
          : page.view === 'findings' ? <span>{String(row.event_time_utc)} · {String(row.observed_measurement)} observed bytes · statistical anomaly · {String(row.flow_id)}</span>
          : <span>Batch {String(row.batch_id)} · revision {String(row.revision)} · {row.observed_rows === null ? 'legacy batch' : String(row.observed_rows) + ' observed rows'}</span>}
      </li>)}</ul>}
      {page.next_offset !== null && <p>Next offset: {page.next_offset}. Request a fresh grant for that page at revision {page.revision}.</p>}
      <button type="button" onClick={() => { setPage(null); grant.current?.focus(); }}>Clear private results</button>
    </div>}
  </section>;
}
