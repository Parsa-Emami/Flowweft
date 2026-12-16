import { parseCoverage, type CoverageView } from '../lib/coverage';

const required = ['event_time','src_ip','src_port','dst_ip','dst_port','transport','duration',
  'orig_bytes','resp_bytes','orig_packets','resp_packets'];
const fields = [...required,'service'];
type Status = 'no_valid_rows' | 'review_future_timestamp' | 'review_rejections' | 'ready_for_review';
export type QualityView = {
  status: Status; sourceFormat: string; mappingVersion: string; digest: string;
  mapping: [string,string][]; timestampUnit: string; durationUnit: string;
  checked: string; earliest: string | null; latest: string | null; ageMs: number | null;
  coverage: CoverageView; unique: number; duplicates: number;
};
function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}
function text(value: unknown, max = 128): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value);
}
function utc(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

export function parseReadiness(value: unknown, selected: unknown): QualityView | null {
  if (!record(value) || !record(selected) || value.kind !== 'readiness-receipt' ||
      value.schema_version !== 1 || value.scope !== 'readiness-only' ||
      value.status !== 'preview_complete' || value.committed !== false || value.retained !== false ||
      value.batch_id !== selected.batch_id || value.source_bytes !== selected.source_bytes ||
      value.row_count !== selected.row_count || !record(value.quality)) return null;
  const counts = [value.row_count,value.unique_count,value.duplicate_count,value.rejected_count];
  if (!counts.every(n => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= 10000)) return null;
  const [received, unique, duplicates, rejected] = counts as number[];
  if (!received || unique + duplicates + rejected !== received || typeof value.batch_id !== 'string') return null;
  const coverage = parseCoverage(value.coverage, {row_count: received, unique_count: unique,
    duplicate_count: duplicates, rejected_count: rejected, batch_id: value.batch_id});
  if (!coverage || !record(value.coverage) || value.coverage.input_digest_sha256 !== selected.input_digest_sha256) return null;
  const q = value.quality;
  if (q.schema_version !== 1 || q.capture_coverage !== 'unknown' || q.processing_authorized !== false ||
      q.source_format !== selected.source_format || !['csv-flow','zeek-conn-log'].includes(String(q.source_format)) ||
      !text(q.mapping_version) || q.mapping_version !== selected.mapping_version ||
      typeof q.input_digest_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(q.input_digest_sha256) ||
      q.input_digest_sha256 !== selected.input_digest_sha256 ||
      !record(q.mapping) || !record(selected.mapping) || !record(q.units) || !record(q.freshness)) return null;
  const mapping = q.mapping, declared = selected.mapping;
  const entries = Object.entries(mapping);
  if (entries.length !== Object.keys(declared).length || !required.every(k => Object.hasOwn(mapping,k)) ||
      !entries.every(([k,v]) => fields.includes(k) && text(v) && declared[k] === v) ||
      new Set(entries.map(([,v]) => v)).size !== entries.length) return null;
  const units = q.units;
  if (units.timestamp_input !== selected.timestamp_unit || !['unix_seconds','utc_milliseconds'].includes(String(units.timestamp_input)) ||
      units.duration_input !== selected.duration_unit || !['seconds','milliseconds'].includes(String(units.duration_input)) ||
      units.timestamp_output !== 'UTC milliseconds' || units.duration_output !== 'milliseconds' ||
      units.bytes !== 'bytes' || units.packets !== 'packets') return null;
  const f = q.freshness;
  if (f.basis !== 'latest-valid-observed-event' || !utc(f.checked_at_utc)) return null;
  const checked = f.checked_at_utc, earliest = f.earliest_event_utc, latest = f.latest_event_utc, age = f.age_ms;
  let status: Status;
  if (unique === 0) {
    if (earliest !== null || latest !== null || age !== null) return null;
    status = 'no_valid_rows';
  } else {
    if (!utc(earliest) || !utc(latest) || earliest > latest ||
        typeof age !== 'number' || !Number.isSafeInteger(age) || Date.parse(checked) - Date.parse(latest) !== age) return null;
    status = age < 0 ? 'review_future_timestamp' : rejected ? 'review_rejections' : 'ready_for_review';
  }
  if (q.status !== status) return null;
  return {status, sourceFormat: String(q.source_format), mappingVersion: q.mapping_version, digest: q.input_digest_sha256,
    mapping: entries as [string,string][], timestampUnit: String(units.timestamp_input), durationUnit: String(units.duration_input),
    checked, earliest: earliest as string|null, latest: latest as string|null, ageMs: age as number|null,
    coverage, unique, duplicates};
}

function ageLabel(ms: number | null) {
  if (ms === null) return 'Unavailable — no valid observed timestamp';
  const seconds = Math.floor(Math.abs(ms) / 1000);
  const days = Math.floor(seconds / 86400), hours = Math.floor(seconds % 86400 / 3600);
  const minutes = Math.floor(seconds % 3600 / 60), rest = seconds % 60;
  return ms < 0 ? 'Future timestamp — ' + days + 'd ' + hours + 'h ' + minutes + 'm ' + rest + 's ahead'
    : days + 'd ' + hours + 'h ' + minutes + 'm ' + rest + 's old';
}

export function Imports({ quality }: { quality: QualityView }) {
  const c = quality.coverage;
  const message = {ready_for_review:'All supplied rows valid — review before processing',
    review_rejections:'Review required — rejected rows present',
    review_future_timestamp:'Review required — timestamp is in the future',
    no_valid_rows:'No valid observations — processing unavailable'}[quality.status];
  return <section aria-label="Import readiness report" className="import-quality">
    <h3>Pre-processing review</h3>
    <p>{message}. This preview does not authorize processing, persist data or infer attacks.</p>
    <dl className="quality-facts">
      <div><dt>Source format</dt><dd>{quality.sourceFormat}</dd></div>
      <div><dt>Mapping version</dt><dd>{quality.mappingVersion}</dd></div>
      <div><dt>Timestamp unit</dt><dd>{quality.timestampUnit} → UTC milliseconds</dd></div>
      <div><dt>Duration unit</dt><dd>{quality.durationUnit} → milliseconds</dd></div>
      <div><dt>Byte and packet counters</dt><dd>bytes · packets</dd></div>
      <div><dt>Data age</dt><dd>{ageLabel(quality.ageMs)}</dd></div>
      <div><dt>Earliest valid event</dt><dd>{quality.earliest ?? 'Unavailable'}</dd></div>
      <div><dt>Latest valid event</dt><dd>{quality.latest ?? 'Unavailable'}</dd></div>
      <div><dt>Checked at (UTC)</dt><dd>{quality.checked}</dd></div>
      <div><dt>Source SHA-256</dt><dd><code>{quality.digest}</code></dd></div>
    </dl>
    <p>Age is measured from the latest valid observed event at review time, not file modification time.</p>
    <h3>Mapping preview</h3>
    <table aria-label="Validated mapping" className="quality-table"><thead><tr><th scope="col">Semantic field</th><th scope="col">Source column</th></tr></thead>
      <tbody>{quality.mapping.map(([field,column]) => <tr key={field}><th scope="row">{field}</th><td>{column}</td></tr>)}</tbody></table>
    <h3>Declared source quality</h3>
    <p>Received: {c.received} · Unique observations: {quality.unique} · Duplicates: {quality.duplicates}</p>
    <p>Rejected rows: {c.rejected}/{c.received} ({(100*c.rejected/c.received).toFixed(2)}%)</p>
    <p>Network capture coverage: unknown.</p>
    {c.reasons.length > 0 && <table aria-label="Rejection reasons" className="quality-table"><thead><tr><th scope="col">Reason</th><th scope="col">Count</th></tr></thead>
      <tbody>{c.reasons.map(([reason,count]) => <tr key={reason}><th scope="row">{reason}</th><td>{count}</td></tr>)}</tbody></table>}
    {c.examples.length > 0 && <table aria-label="Rejected row examples" className="quality-table"><caption>First {c.examples.length} rejected rows</caption>
      <thead><tr><th scope="col">Source row</th><th scope="col">Reason</th></tr></thead>
      <tbody>{c.examples.map(row => <tr key={row.source_row_number}><th scope="row">{row.source_row_number}</th><td>{row.reason_code}</td></tr>)}</tbody></table>}
  </section>;
}
