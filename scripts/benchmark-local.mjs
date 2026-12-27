// Local, single-owner benchmark. Keep stdout machine-readable and errors bounded.
import { spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { ENGINE_VERSIONS, probeEngineEnvironment } from './engine-preflight.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const python = join(root, '.venv', 'bin', 'python');
const limits = { cwd: root, encoding: 'utf8', timeout: 120_000, maxBuffer: 128 * 1024 };
const hash = /^[a-f0-9]{64}$/;
const count = n => Number.isSafeInteger(n) && n >= 0;
const metrics = record => record && count(record.wall_ns) && record.wall_ns > 0 &&
  count(record.cpu_ns) && count(record.peak_rss_bytes) && record.peak_rss_bytes > 0 &&
  count(record.disk_bytes) && record.disk_bytes > 0 && count(record.allocated_disk_bytes);

export function validMeasurement(value, identity) {
  if (value?.schema_version !== 1 || value.kind !== 'local-workload' || value.status !== 'complete' ||
      !/^sha256:[a-f0-9]{64}$/.test(identity) || value.source_identity !== identity ||
      value.fixture_license !== 'CC0-1.0' || !hash.test(value.fixture_identity) ||
      value.hardware?.system !== 'Linux' || value.hardware.machine !== 'x86_64' ||
      !['logical_cpus', 'physical_memory_bytes', 'free_disk_bytes'].every(k => count(value.hardware[k]) && value.hardware[k] > 0) ||
      !['python', 'pyarrow', 'duckdb'].every(k => value.versions?.[k] === ENGINE_VERSIONS[k])) return false;
  const { target, over_limit: over, cancellation, saturation, restart } = value;
  if (![target, over, cancellation, saturation, restart].every(metrics)) return false;
  const refused = (item, code) => item.status === 'rejected' && item.error_code === code;
  for (const round of [value, restart]) {
    if (![round.over_limit, round.cancellation, round.saturation].every(metrics) ||
        !refused(round.over_limit, 'INVALID_CONTRACT') || !refused(round.cancellation, 'QUERY_CANCELLED') ||
        !refused(round.saturation, 'STORAGE_BUSY') || round.over_limit.source_sha256 !== over.source_sha256 ||
        round.over_limit.rows !== 10_001 || round.over_limit.source_bytes !== 670_160) return false;
  }
  return target.status === 'committed' && target.revision === 1 && !!target.partition_id &&
    target.rows === 2_000 &&
    target.source_sha256 === value.fixture_identity && target.source_bytes === 134_093 &&
    target.observed?.kind === 'observed-query-receipt' && target.observed.flow_count === target.rows &&
    target.observed.orig_bytes === '200143' && target.observed.resp_bytes === '0' &&
    target.inference?.kind === 'statistical-inference-receipt' && hash.test(target.inference.inference_sha256) &&
    target.inference.finding_count === 1 && target.inference.observed_measurement === '240' &&
    hash.test(over.source_sha256) && over.source_sha256 !== target.source_sha256 &&
    restart.status === 'replayed' && ['revision', 'partition_id', 'source_sha256', 'source_bytes', 'rows', 'observed', 'inference', 'disk_bytes']
      .every(k => isDeepStrictEqual(target[k], restart[k]));
}

function fail(error_code) {
  process.exitCode = 2;
  console.error(JSON.stringify({ schema_version: 1, status: 'error', error_code }));
}

function main() {
  if (process.argv.length !== 2) return fail('INVALID_ARGUMENTS');
  if (process.platform !== 'linux' || process.arch !== 'x64') return fail('UNSUPPORTED_PROFILE');
  const probe = probeEngineEnvironment(python, spawnSync, root);
  if (!probe.ok) return fail(probe.error);
  const run = spawnSync(python, ['-m', 'benchmarks.local_workload'], limits);
  if (run.error || run.signal) return fail(run.error?.code === 'ETIMEDOUT' ? 'WORKLOAD_TIMEOUT' : 'WORKLOAD_UNAVAILABLE');
  if (run.status !== 0) {
    let error;
    try { error = JSON.parse(run.stderr); } catch { return fail('WORKLOAD_FAILED'); }
    return fail(typeof error?.error_code === 'string' && /^[A-Z_]{1,64}$/.test(error.error_code)
      ? error.error_code : 'WORKLOAD_FAILED');
  }
  const source = spawnSync(python, ['scripts/source_identity.py'], limits);
  if (source.status !== 0) return fail('SOURCE_UNAVAILABLE');
  let result;
  try { result = JSON.parse(run.stdout); } catch { return fail('INVALID_MEASUREMENT'); }
  if (result?.source_identity !== source.stdout.trim()) return fail('SOURCE_CHANGED');
  if (!validMeasurement(result, source.stdout.trim())) return fail('INVALID_MEASUREMENT');
  console.log(JSON.stringify(result, null, 2));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
