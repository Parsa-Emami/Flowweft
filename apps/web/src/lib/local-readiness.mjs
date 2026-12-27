// SPDX-License-Identifier: Apache-2.0
const fields = ['schema_version', 'kind', 'engine', 'providers', 'storage'];

export function validReadiness(value, status) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== fields.length || !fields.every(key => Object.hasOwn(value, key))) return false;
  const { engine, providers, storage } = value;
  if (value.schema_version !== 1 || value.kind !== 'local-readiness' ||
      !['ready', 'unavailable'].includes(engine) ||
      !['ready', 'unavailable'].includes(providers) ||
      !['ready', 'unconfigured', 'unavailable'].includes(storage)) return false;
  if (engine === 'unavailable' && (providers !== 'unavailable' || storage !== 'unavailable')) return false;
  return status === ([engine, providers, storage].includes('unavailable') ? 503 : 200);
}
