// SPDX-License-Identifier: Apache-2.0
import { useEffect, useState } from 'react';
import { validReadiness } from './lib/local-readiness.mjs';

type State = 'ready' | 'unavailable';
type Readiness = { engine: State; providers: State; storage: State | 'unconfigured' };
type Props = { path: '/api/v1/readiness'; onEngine: (online: boolean) => void };

async function probe(path: string, signal: AbortSignal) {
  try {
    const response = await fetch(path, { cache: 'no-store', credentials: 'omit', redirect: 'error', signal });
    if (response.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') return null;
    return { status: response.status, body: await response.json() };
  } catch {
    return null;
  }
}

const versionNumber = (value: unknown) => typeof value === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(value);

export function LocalReadiness({ path, onEngine }: Props) {
  const [attempt, setAttempt] = useState(0);
  const [web, setWeb] = useState<boolean>();
  const [version, setVersion] = useState<string | null>();
  const [result, setResult] = useState<Readiness | null>();
  const checking = web === undefined || version === undefined || result === undefined;

  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(7000)]);
    void probe('/healthz', signal).then(response => {
      if (!controller.signal.aborted) setWeb(response?.status === 200 &&
        response.body?.status === 'ok' && response.body?.scope === 'web-shell');
    });
    void probe('/api/v1/version', signal).then(response => {
      if (controller.signal.aborted) return;
      const value = response?.body;
      const online = response?.status === 200 && value?.schema_version === 1 &&
        value.service === 'flowweft-engine' && value.api_version === 'v1' &&
        value.domain_workflow === 'not_implemented' && versionNumber(value.version) && versionNumber(value.python_version);
      setVersion(online ? `${value.version} · CPython ${value.python_version}` : null);
      onEngine(online);
    });
    void probe(path, signal).then(response => {
      if (!controller.signal.aborted) setResult(response && validReadiness(response.body, response.status) ? response.body : null);
    });
    return () => controller.abort();
  }, [attempt, onEngine, path]);

  function refresh() {
    if (checking) return;
    setWeb(undefined);
    setVersion(undefined);
    setResult(undefined);
    onEngine(false);
    setAttempt(value => value + 1);
  }

  return <section className="panel" aria-labelledby="local-readiness">
    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
      <h2 id="local-readiness" style={{ margin: 0 }}>Local readiness</h2>
      <button type="button" aria-disabled={checking} onClick={refresh}>Refresh readiness</button>
    </div>
    <p role="status" aria-label="Engine status" data-engine-state={version === undefined ? 'checking' : version ? 'online' : 'unavailable'}>
      {version === undefined ? 'Checking the local engine version…' : version
        ? `Local engine online · ${version}. Preview flow files here. Use the local CLI to commit a batch.`
        : 'Local engine unavailable. Check that the engine is running and reports its version.'}
    </p>
    <div role="status" aria-label="Service checks" style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 24px' }}>
      <span className={web === false ? 'error' : ''}>Web: {web === undefined ? 'checking' : web ? 'online' : 'unavailable'}</span>
      {result === undefined ? <span>Checking readiness…</span> : result === null
        ? <span className="error">Readiness could not be verified. Refresh to try again.</span>
        : <>
          <span className={result.engine === 'unavailable' ? 'error' : ''}>Engine: {result.engine}</span>
          <span className={result.providers === 'unavailable' ? 'error' : ''}>Providers: {result.providers}</span>
          <span className={result.storage === 'unavailable' ? 'error' : ''}>Storage: {result.storage}</span>
        </>}
    </div>
  </section>;
}
