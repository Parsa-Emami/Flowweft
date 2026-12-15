import { useEffect, useRef, useState } from 'react';

const maxSample = 24 * 1024;
const fields = ['event_time', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'transport', 'duration', 'orig_bytes', 'resp_bytes', 'orig_packets', 'resp_packets', 'service'];
const example = JSON.stringify({
  schema_version: 1, source_format: 'csv-flow', record_kind: 'flow',
  mapping_version: 'mapping-v1', timestamp_unit: 'unix_seconds', duration_unit: 'seconds',
  mapping: Object.fromEntries(fields.filter(field => field !== 'service').map(field => [field, ''])),
}, null, 2);

export function SchemaMapping({ available }: { available: boolean }) {
  const [sample, setSample] = useState<File | null>(null);
  const [config, setConfig] = useState(example);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string; columns?: string[] } | null>(null);
  const running = useRef<AbortController | null>(null);
  const version = useRef(0);
  useEffect(() => () => { version.current++; running.current?.abort(); }, []);
  function reset() {
    version.current++;
    running.current?.abort();
    running.current = null;
    setBusy(false);
    setResult(null);
  }
  async function submit() {
    if (!sample || !available || running.current) return;
    if (sample.size > maxSample || new TextEncoder().encode(config).length > 8192) {
      setResult({ ok: false, text: 'SIZE_LIMIT_EXCEEDED' }); return;
    }
    const generation = ++version.current;
    const abort = new AbortController();
    running.current = abort;
    const timer = setTimeout(() => abort.abort(), 5000);
    setBusy(true); setResult(null);
    try {
      const source = new TextDecoder('utf-8', { fatal: true }).decode(await sample.arrayBuffer());
      const body = JSON.stringify({ mapping_config: config, source_sample: source });
      if (new TextEncoder().encode(body).length > 65536) {
        throw new Error('SIZE_LIMIT_EXCEEDED');
      }
      const response = await fetch('/api/v1/import/schema', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body, cache: 'no-store', credentials: 'omit', signal: abort.signal,
      });
      const value = await response.json();
      if (generation !== version.current) return;
      if (value?.schema_version !== 1 || value?.scope !== 'schema-only' || value?.committed !== false) {
        throw new Error('ENGINE_UNAVAILABLE');
      }
      if (response.ok && value.kind === 'mapping-receipt' && value.status === 'mapped' &&
          Array.isArray(value.columns) && value.columns.length <= 128 &&
          value.columns.every((column: unknown) => typeof column === 'string')) {
        setResult({ ok: true, text: 'Explicit schema mapping validated. No data committed.', columns: value.columns });
      } else if (!response.ok && value.kind === 'mapping-error' && value.status === 'rejected' &&
                 typeof value.error_code === 'string' && /^[A-Z_]{1,64}$/.test(value.error_code)) {
        const missing = Array.isArray(value.fields) ? value.fields.filter((field: unknown) => typeof field === 'string' && /^[a-z_]+$/.test(field)) : [];
        setResult({ ok: false, text: value.error_code + (missing.length ? ': ' + missing.join(', ') : '') });
      } else throw new Error('ENGINE_UNAVAILABLE');
    } catch (error) {
      if (generation === version.current) {
        const code = error instanceof Error && error.message === 'SIZE_LIMIT_EXCEEDED' ? error.message :
          abort.signal.aborted ? 'TIME_LIMIT_EXCEEDED' : 'MALFORMED_SOURCE_OR_ENGINE_UNAVAILABLE';
        setResult({ ok: false, text: code });
      }
    } finally {
      clearTimeout(timer);
      if (generation === version.current) { running.current = null; setBusy(false); }
    }
  }
  return <section className="panel" aria-label="Explicit schema mapping">
    <div className="eyebrow">C07 · source schema</div>
    <h2>Map CSV or Zeek flow fields</h2>
    <p>Select a small complete UTF-8 sample (24 KiB maximum) and explicitly map every required semantic field. Declare flow records and units; no automatic inference, upload to external services, or storage commit.</p>
    <label className="file-button">Choose flow source sample
      <input aria-label="Choose flow source sample" type="file" accept=".csv,.log,.tsv,.txt"
        onChange={event => { reset(); setSample(event.target.files?.[0] ?? null); event.target.value = ''; }}/>
    </label>
    <p className="muted">{sample?.name ?? 'No sample selected'}</p>
    <label>Explicit mapping JSON
      <textarea aria-label="Explicit mapping JSON" rows={14} style={{ width: '100%', boxSizing: 'border-box' }}
        value={config} onChange={event => { reset(); setConfig(event.target.value); }}/>
    </label>
    <button type="button" disabled={!available || !sample || busy} onClick={() => { void submit(); }}>Validate schema mapping</button>
    {' '}{busy && <button type="button" onClick={() => { reset(); setResult({ ok: false, text: 'CANCELLED' }); }}>Cancel mapping</button>}
    {busy && <p role="status">Validating mapping…</p>}
    {result && <div role={result.ok ? 'status' : 'alert'} className={result.ok ? 'preview' : 'error'}>
      <p>{result.text}</p>
      {result.columns && <ul>{result.columns.map(column => <li key={column}><code>{column}</code></li>)}</ul>}
    </div>}
  </section>;
}
