import { useEffect, useRef, useState } from 'react';

const maxBytes = 65536;
type Outcome = { state: 'idle' | 'validating' } | { state: 'done' | 'error'; message: string };

export function ContractValidation({ available }: { available: boolean }) {
  const [file, setFile] = useState<File | null>(null);
  const [outcome, setOutcome] = useState<Outcome>({ state: 'idle' });
  const controller = useRef<AbortController | null>(null);
  const generation = useRef(0);
  useEffect(() => () => { generation.current++; controller.current?.abort(); }, []);
  function reset() {
    generation.current++;
    controller.current?.abort();
    controller.current = null;
    setOutcome({ state: 'idle' });
  }
  async function validate() {
    if (!file || !available || controller.current) return;
    if (file.size > maxBytes) {
      setOutcome({ state: 'error', message: 'SIZE_LIMIT_EXCEEDED' });
      return;
    }
    const current = ++generation.current;
    const abort = new AbortController();
    controller.current = abort;
    const timer = setTimeout(() => abort.abort(), 5000);
    setOutcome({ state: 'validating' });
    try {
      const response = await fetch('/api/v1/contracts/validate', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: file, credentials: 'omit', cache: 'no-store', signal: abort.signal,
      });
      const value = await response.json();
      if (generation.current !== current) return;
      if (value?.schema_version !== 1 || value?.scope !== 'contract-only' || value?.committed !== false) {
        throw new Error('ENGINE_UNAVAILABLE');
      }
      if (response.ok && value.kind === 'validation-receipt' && value.status === 'validated' &&
          Number.isInteger(value.row_count) && value.row_count >= 1 && value.row_count <= 10000) {
        setOutcome({ state: 'done', message: 'Contract validated: ' + value.row_count + ' declared rows. No data committed.' });
      } else if (!response.ok && value.kind === 'validation-error' && value.status === 'rejected' &&
                 typeof value.error_code === 'string' && /^[A-Z_]{1,64}$/.test(value.error_code)) {
        setOutcome({ state: 'error', message: value.error_code });
      } else throw new Error('ENGINE_UNAVAILABLE');
    } catch {
      if (generation.current === current) {
        setOutcome({ state: 'error', message: abort.signal.aborted ? 'TIME_LIMIT_EXCEEDED' : 'ENGINE_UNAVAILABLE' });
      }
    } finally {
      clearTimeout(timer);
      if (generation.current === current) controller.current = null;
    }
  }
  return <section className="panel" aria-label="Flow-batch contract validation">
    <div className="eyebrow">C04 · contract validation</div>
    <h2>Validate a flow-batch descriptor</h2>
    <p>Choose a v1 JSON descriptor and explicitly validate it with the local engine. This checks its typed contract, not source bytes or actual flow analysis. Nothing is persisted.</p>
    <label className="file-button">Choose flow-batch descriptor
      <input aria-label="Choose flow-batch descriptor" type="file" accept=".json,application/json"
        onChange={event => { reset(); setFile(event.target.files?.[0] ?? null); event.target.value = ''; }}/>
    </label>
    <p className="muted">{file ? file.name : 'No descriptor selected'} · Maximum 64 KiB</p>
    <button type="button" disabled={!file || !available || outcome.state === 'validating'} onClick={() => { void validate(); }}>Validate contract</button>
    {' '}{outcome.state === 'validating' && <button type="button" onClick={() => { reset(); setOutcome({ state: 'error', message: 'CANCELLED' }); }}>Cancel validation</button>}
    {outcome.state === 'validating' && <p role="status">Validating…</p>}
    {outcome.state === 'done' && <p role="status">{outcome.message}</p>}
    {outcome.state === 'error' && <p role="alert" className="error">{outcome.message}</p>}
  </section>;
}
