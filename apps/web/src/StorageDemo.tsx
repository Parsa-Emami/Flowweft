import { useRef, useState } from 'react';

export function StorageDemo({ available }: { available: boolean }) {
  const grant = useRef<HTMLInputElement>(null);
  const active = useRef(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  async function submit() {
    if (active.current || !grant.current || !available) return;
    const token = grant.current.value;
    grant.current.value = '';
    setResult(null);
    if (!/^[a-f0-9]{64}$/.test(token)) { setResult({ ok: false, text: 'ACCESS_DENIED' }); return; }
    active.current = true;
    setBusy(true);
    try {
      const response = await fetch('/api/v1/storage/demo/commit', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant: token }), credentials: 'omit', cache: 'no-store',
        signal: AbortSignal.timeout(5000),
      });
      const value = await response.json();
      if (response.ok && value.kind === 'storage-demo-receipt' && value.schema_version === 1 &&
          value.committed === true && value.workspace_id === 'ws-c04-synthetic' &&
          value.batch_id === 'batch-c04' && value.operation_id === 'op-c05-synthetic' &&
          ['committed', 'replayed'].includes(value.status) && Number.isInteger(value.revision) && value.revision >= 1) {
        setResult({ ok: true, text: 'Synthetic batch ' + value.status + ' at revision ' + value.revision + '.' });
      } else if (!response.ok && value.kind === 'storage-demo-error' && value.committed === false &&
          typeof value.error_code === 'string' && /^[A-Z_]{1,64}$/.test(value.error_code)) {
        setResult({ ok: false, text: value.error_code });
      } else throw new Error();
    } catch {
      setResult({ ok: false, text: 'ENGINE_UNAVAILABLE — outcome unknown; use a fresh owner grant to retry.' });
    } finally {
      active.current = false; setBusy(false);
    }
  }
  return <section className="panel" aria-label="Owner-authorized storage demo">
    <div className="eyebrow">C05 · local owner only</div>
    <h2>Commit the synthetic reference batch</h2>
    <p>Disabled by default. A locally provisioned owner must explicitly mint a short-lived, single-use grant. This action writes only the built-in synthetic fixture; no uploaded files or arbitrary paths are accepted.</p>
    <label>One-time owner grant<input type="password" ref={grant} aria-label="One-time owner grant"
      autoComplete="off" spellCheck={false} maxLength={64}/></label>
    <button type="button" disabled={!available || busy} onClick={() => { void submit(); }}>Commit synthetic batch</button>
    {result && <p role={result.ok ? 'status' : 'alert'} className={result.ok ? 'preview' : 'error'}>{result.text}</p>}
  </section>;
}
