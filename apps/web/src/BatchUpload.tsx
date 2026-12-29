import { useEffect, useRef, useState } from 'react';
import { parseCoverage, type CoverageView } from './lib/coverage';
import { Imports, parseReadiness, type QualityView } from './pages/Imports';

const maximum = 16 * 1024 * 1024;
type PreviewRow = { source_row_number: number; original: Record<string, string>; normalized: Record<string, string | number> | null; reason_code: string | null; invalid_field: string | null; timezone_ambiguous: boolean; timestamp_unit: string; duration_unit: string };
export function BatchUpload({ available }: { available: boolean }) {
  const [source, setSource] = useState<File | null>(null);
  const [descriptor, setDescriptor] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string; rows?: PreviewRow[]; ids?: string[]; coverage?: CoverageView; quality?: QualityView } | null>(null);
  const current = useRef<AbortController | null>(null);
  const sourcePicker = useRef<HTMLInputElement>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current++; current.current?.abort(); }, []);
  function reset() {
    generation.current++;
    current.current?.abort(); current.current = null;
    setBusy(false); setResult(null);
  }
  function cancel() {
    if (!current.current) return;
    reset();
    setResult({ ok: false, text: 'CANCELLED' });
    sourcePicker.current?.focus();
  }
  async function upload(normalize = false, identify = false, readiness = false) {
    if (!source || !descriptor || !available || current.current) return;
    if (!source.size || !descriptor.size) {
      setResult({ ok: false, text: !source.size ? 'EMPTY_SOURCE' : 'EMPTY_DESCRIPTOR' }); return;
    }
    if (source.size > maximum || descriptor.size > 6144) {
      setResult({ ok: false, text: 'SIZE_LIMIT_EXCEEDED' }); return;
    }
    const id = ++generation.current;
    const abort = new AbortController();
    current.current = abort; setBusy(true); setResult(null);
    const timer = setTimeout(() => abort.abort(), readiness ? 19000 : 17000);
    try {
      const raw = new Uint8Array(await descriptor.arrayBuffer());
      const encoded = btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      if (encoded.length > 8192) throw new Error('SIZE_LIMIT_EXCEEDED');
      if (id !== generation.current) return;
      const response = await fetch(readiness ? '/api/v1/import/readiness' : identify ? '/api/v1/import/identity' : normalize ? '/api/v1/import/normalize' : '/api/v1/import/upload', {
        method: 'POST', body: source, headers: {
          'Content-Type': 'application/octet-stream', 'X-Flowweft-Descriptor': encoded,
        }, cache: 'no-store', credentials: 'omit', signal: abort.signal,
      });
      const value = await response.json();
      if (id !== generation.current) return;
      if (value?.schema_version !== 1 || value?.scope !== (readiness ? 'readiness-only' : identify ? 'identity-only' : normalize ? 'normalization-only' : 'upload-only') ||
          value?.committed !== false || value?.retained !== false) throw new Error('ENGINE_UNAVAILABLE');
      if (readiness && response.ok) {
        const selected = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
        const quality = parseReadiness(value, selected);
        if (!quality || value.source_bytes !== source.size) throw new Error('ENGINE_UNAVAILABLE');
        setResult({ ok: true, text: 'Pre-processing review complete; no batch committed.', quality });
      } else if (identify && response.ok && value.kind === 'identity-receipt' && value.status === 'preview_complete' &&
          value.source_bytes === source.size &&
          [value.row_count, value.unique_count, value.duplicate_count, value.rejected_count].every(
            n => Number.isInteger(n) && n >= 0 && n <= 10000) && value.row_count > 0 &&
          value.unique_count + value.duplicate_count + value.rejected_count === value.row_count &&
          Array.isArray(value.flow_id_examples) && value.flow_id_examples.length <= 3 &&
          value.flow_id_examples.every((id: unknown) => typeof id === 'string' && /^[a-f0-9]{64}$/.test(id))) {
        const coverage = parseCoverage(value.coverage, value);
        if (!coverage) throw new Error('ENGINE_UNAVAILABLE');
        setResult({ ok: true, text: 'Unique observations: ' + value.unique_count + '; duplicates: ' +
          value.duplicate_count + '; rejected: ' + value.rejected_count +
          '. Preview only; no batch committed.', ids: value.flow_id_examples, coverage });
      } else if (normalize && response.ok && value.kind === 'normalization-receipt' &&
          value.status === 'preview_complete' && value.source_bytes === source.size &&
          [value.row_count, value.normalized_count, value.rejected_count, value.timezone_ambiguous_count].every(
            n => Number.isInteger(n) && n >= 0 && n <= 10000) &&
          value.row_count > 0 && value.normalized_count + value.rejected_count === value.row_count &&
          value.timezone_ambiguous_count <= value.rejected_count &&
          Array.isArray(value.normalized_examples) && Array.isArray(value.rejected_examples) &&
          value.normalized_examples.length <= 3 && value.rejected_examples.length <= 3) {
        setResult({ ok: true, text: 'Normalized ' + value.normalized_count + ' of ' + value.row_count +
          ' rows; rejected ' + value.rejected_count + '; timezone ambiguous ' + value.timezone_ambiguous_count +
          '. Preview only; no batch committed.', rows: [...value.normalized_examples, ...value.rejected_examples] });
      } else if (!normalize && !identify && response.ok && value.kind === 'upload-receipt' && value.status === 'received_verified' &&
          value.source_bytes === source.size && Number.isInteger(value.row_count) &&
          value.row_count >= 1 && value.row_count <= 10000 &&
          typeof value.input_digest_sha256 === 'string' && /^[a-f0-9]{64}$/.test(value.input_digest_sha256)) {
        setResult({ ok: true, text: 'Received and verified ' + value.row_count + ' rows (' + value.source_bytes +
          ' bytes). Temporary bytes released; no batch committed.' });
      } else if (!response.ok && value.kind === (readiness ? 'readiness-error' : identify ? 'identity-error' : normalize ? 'normalization-error' : 'upload-error') && value.status === 'rejected' &&
          typeof value.error_code === 'string' && /^[A-Z_]{1,64}$/.test(value.error_code)) {
        setResult({ ok: false, text: value.error_code });
      } else throw new Error('ENGINE_UNAVAILABLE');
    } catch (error) {
      if (id === generation.current) setResult({ ok: false, text: abort.signal.aborted ? 'TIME_LIMIT_EXCEEDED' :
        error instanceof Error && error.message === 'SIZE_LIMIT_EXCEEDED' ? error.message : 'ENGINE_UNAVAILABLE' });
    } finally {
      clearTimeout(timer);
      if (id === generation.current) { current.current = null; setBusy(false); }
    }
  }
  return <section className="panel" aria-label="Bounded private upload"
    onKeyDown={event => { if (event.key === 'Escape' && busy) cancel(); }}>
    <div className="eyebrow">C08 · private transfer</div>
    <h2>Verify a full flow source transfer</h2>
    <p>Select a CSV or Zeek source and its matching C04 descriptor containing the declared size, SHA-256, row count and explicit mapping. The local engine checks the streamed file; no persistent batch or external upload is created.</p>
    <label className="file-button">Choose full flow source
      <input ref={sourcePicker} aria-label="Choose full flow source" type="file" accept=".csv,.log,.tsv,.txt"
        onChange={event => { reset(); setSource(event.target.files?.[0] ?? null); event.target.value = ''; }}/>
    </label>
    <p className="muted">{source?.name ?? 'No source selected'} · Maximum 16 MiB</p>
    <label className="file-button">Choose matching descriptor
      <input aria-label="Choose matching descriptor" type="file" accept=".json,application/json"
        onChange={event => { reset(); setDescriptor(event.target.files?.[0] ?? null); event.target.value = ''; }}/>
    </label>
    <p className="muted">{descriptor?.name ?? 'No descriptor selected'}</p>
    {!available && <p className="muted">Local engine unavailable — pre-processing review requires the pinned providers.</p>}
    {(!source || !descriptor) && <p className="muted">Select both source and descriptor before pre-processing review.</p>}
    <button type="button" disabled={!source || !descriptor || !available || busy} onClick={() => { void upload(false, false, true); }}>Review import readiness</button>
    {' '}<button type="button" disabled={!source || !descriptor || !available || busy} onClick={() => { void upload(); }}>Verify full transfer</button>
    {' '}<button type="button" disabled={!source || !descriptor || !available || busy} onClick={() => { void upload(true); }}>Preview normalized flows</button>
    {' '}<button type="button" disabled={!source || !descriptor || !available || busy} onClick={() => { void upload(false, true); }}>Preview unique flows</button>
    {' '}{busy && <button type="button" aria-keyshortcuts="Escape" onClick={cancel}
      ref={button => { if (button && document.activeElement === document.body) button.focus(); }}>Cancel transfer</button>}
    {busy && <p role="status">Receiving and checking source…</p>}
    {result && <p role={result.ok ? 'status' : 'alert'} className={result.ok ? 'preview' : 'error'}>{result.text}</p>}
    {result?.quality && <Imports quality={result.quality}/>}
    {result?.ids && <section aria-label="Flow identity examples"><h3>Stable flow IDs (up to 3)</h3><ul>{result.ids.map(id => <li key={id}><code style={{ overflowWrap: 'anywhere' }}>{id}</code></li>)}</ul></section>}
    {result?.coverage && <section aria-label="Source coverage">
      <h3>Declared source coverage</h3>
      <p>{result.coverage.status === 'all_rows_valid' ? 'All supplied rows valid' :
          result.coverage.status === 'partial' ? 'Partial source coverage — rejected rows present' : 'No valid rows — analysis unavailable'}</p>
      <p>Rejected rows: {result.coverage.rejected}/{result.coverage.received} ({(100 * result.coverage.rejected / result.coverage.received).toFixed(2)}%)</p>
      <p>Network capture coverage: unknown. A supplied file cannot establish complete capture.</p>
      {result.coverage.reasons.length > 0 && <ul aria-label="Rejection reason counts">{result.coverage.reasons.map(([reason, count]) =>
        <li key={reason}>{reason}: {count}</li>)}</ul>}
      {result.coverage.examples.length > 0 && <ul aria-label="Quarantined row examples">{result.coverage.examples.map(row =>
        <li key={row.source_row_number}>Row {row.source_row_number}: {row.reason_code}</li>)}</ul>}
    </section>}
    {result?.rows && <section aria-label="Normalization examples"><h3>Original and normalized values (up to 3 per outcome)</h3>{result.rows.map(row => <details key={row.source_row_number}><summary>Row {row.source_row_number}: {row.reason_code ?? 'normalized'}{row.timezone_ambiguous ? ' · timezone ambiguous' : ''}</summary><p>Original timestamp unit: {row.timestamp_unit}; duration unit: {row.duration_unit}</p><pre style={{ overflowWrap: 'anywhere', whiteSpace: 'pre-wrap' }}>{JSON.stringify({ original: row.original, normalized: row.normalized, invalid_field: row.invalid_field }, null, 2)}</pre></details>)}</section>}
  </section>;
}
