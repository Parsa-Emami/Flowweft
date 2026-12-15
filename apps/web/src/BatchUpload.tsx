import { useEffect, useRef, useState } from 'react';

const maximum = 16 * 1024 * 1024;
export function BatchUpload({ available }: { available: boolean }) {
  const [source, setSource] = useState<File | null>(null);
  const [descriptor, setDescriptor] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const current = useRef<AbortController | null>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current++; current.current?.abort(); }, []);
  function reset() {
    generation.current++;
    current.current?.abort(); current.current = null;
    setBusy(false); setResult(null);
  }
  async function upload() {
    if (!source || !descriptor || !available || current.current) return;
    if (!source.size || source.size > maximum || descriptor.size > 6144) {
      setResult({ ok: false, text: 'SIZE_LIMIT_EXCEEDED' }); return;
    }
    const id = ++generation.current;
    const abort = new AbortController();
    current.current = abort; setBusy(true); setResult(null);
    const timer = setTimeout(() => abort.abort(), 17000);
    try {
      const raw = new Uint8Array(await descriptor.arrayBuffer());
      const encoded = btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      if (encoded.length > 8192) throw new Error('SIZE_LIMIT_EXCEEDED');
      if (id !== generation.current) return;
      const response = await fetch('/api/v1/import/upload', {
        method: 'POST', body: source, headers: {
          'Content-Type': 'application/octet-stream', 'X-Flowweft-Descriptor': encoded,
        }, cache: 'no-store', credentials: 'omit', signal: abort.signal,
      });
      const value = await response.json();
      if (id !== generation.current) return;
      if (value?.schema_version !== 1 || value?.scope !== 'upload-only' ||
          value?.committed !== false || value?.retained !== false) throw new Error('ENGINE_UNAVAILABLE');
      if (response.ok && value.kind === 'upload-receipt' && value.status === 'received_verified' &&
          value.source_bytes === source.size && Number.isInteger(value.row_count) &&
          value.row_count >= 1 && value.row_count <= 10000 &&
          typeof value.input_digest_sha256 === 'string' && /^[a-f0-9]{64}$/.test(value.input_digest_sha256)) {
        setResult({ ok: true, text: 'Received and verified ' + value.row_count + ' rows (' + value.source_bytes +
          ' bytes). Temporary bytes released; no batch committed.' });
      } else if (!response.ok && value.kind === 'upload-error' && value.status === 'rejected' &&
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
  return <section className="panel" aria-label="Bounded private upload">
    <div className="eyebrow">C08 · private transfer</div>
    <h2>Verify a full flow source transfer</h2>
    <p>Select a CSV or Zeek source and its matching C04 descriptor containing the declared size, SHA-256, row count and explicit mapping. The local engine checks the streamed file; no persistent batch or external upload is created.</p>
    <label className="file-button">Choose full flow source
      <input aria-label="Choose full flow source" type="file" accept=".csv,.log,.tsv,.txt"
        onChange={event => { reset(); setSource(event.target.files?.[0] ?? null); event.target.value = ''; }}/>
    </label>
    <p className="muted">{source?.name ?? 'No source selected'} · Maximum 16 MiB</p>
    <label className="file-button">Choose matching descriptor
      <input aria-label="Choose matching descriptor" type="file" accept=".json,application/json"
        onChange={event => { reset(); setDescriptor(event.target.files?.[0] ?? null); event.target.value = ''; }}/>
    </label>
    <p className="muted">{descriptor?.name ?? 'No descriptor selected'}</p>
    <button type="button" disabled={!source || !descriptor || !available || busy} onClick={() => { void upload(); }}>Verify full transfer</button>
    {' '}{busy && <button type="button" onClick={() => { reset(); setResult({ ok: false, text: 'CANCELLED' }); }}>Cancel transfer</button>}
    {busy && <p role="status">Receiving and checking source…</p>}
    {result && <p role={result.ok ? 'status' : 'alert'} className={result.ok ? 'preview' : 'error'}>{result.text}</p>}
  </section>;
}
