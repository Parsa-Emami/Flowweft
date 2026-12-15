export type CoverageView = {
  status: 'all_rows_valid' | 'partial' | 'no_valid_rows';
  rejected: number;
  received: number;
  reasons: [string, number][];
  examples: { source_row_number: number; reason_code: string }[];
};

const reasonCodes = new Set(['INVALID_TIMESTAMP', 'INVALID_IP', 'INVALID_PORT',
  'INVALID_TRANSPORT', 'INVALID_DURATION', 'INVALID_COUNTER', 'INVALID_ROW']);

// Treat engine output as untrusted at the UI boundary.
export function parseCoverage(value: unknown, totals: {
  row_count: number; unique_count: number; duplicate_count: number; rejected_count: number;
  batch_id: string;
}): CoverageView | null {
  if (!value || typeof value !== 'object') return null;
  const c = value as Record<string, unknown>;
  const { row_count: received, unique_count: unique, duplicate_count: duplicates, rejected_count: rejected } = totals;
  const valid = unique + duplicates;
  const status = rejected === 0 ? 'all_rows_valid' : valid === 0 ? 'no_valid_rows' : 'partial';
  if (c.schema_version !== 1 || c.kind !== 'batch-coverage' || c.scope !== 'declared-source-rows' ||
      c.capture_coverage !== 'unknown' || c.batch_id !== totals.batch_id ||
      c.received_rows !== received || c.unique_rows !== unique || c.duplicate_rows !== duplicates ||
      c.rejected_rows !== rejected || c.valid_rows !== valid || c.status !== status ||
      c.examples_limit !== 3) return null;
  const fraction = (raw: unknown, numerator: number) => {
    if (!raw || typeof raw !== 'object') return false;
    const f = raw as Record<string, unknown>;
    return f.numerator === numerator && f.denominator === received;
  };
  if (!fraction(c.rejected_fraction, rejected) || !fraction(c.valid_fraction, valid) ||
      !c.reason_counts || typeof c.reason_counts !== 'object' || Array.isArray(c.reason_counts)) return null;
  const reasons: [string, number][] = [];
  for (const [reason, count] of Object.entries(c.reason_counts)) {
    if (!reasonCodes.has(reason) || typeof count !== 'number' || !Number.isInteger(count) ||
        count <= 0 || count > rejected) return null;
    reasons.push([reason, count]);
  }
  if (reasons.reduce((sum, [, count]) => sum + count, 0) !== rejected ||
      !Array.isArray(c.rejected_examples) || c.rejected_examples.length !== Math.min(3, rejected)) return null;
  const examples: CoverageView['examples'] = [];
  const counts = new Map<string, number>();
  let previous = 0;
  for (const row of c.rejected_examples) {
    if (!row || !Number.isInteger(row.source_row_number) || row.source_row_number <= previous ||
        row.source_row_number > received || typeof row.reason_code !== 'string' ||
        !reasons.some(([reason]) => reason === row.reason_code)) return null;
    previous = row.source_row_number;
    counts.set(row.reason_code, (counts.get(row.reason_code) ?? 0) + 1);
    examples.push({ source_row_number: row.source_row_number, reason_code: row.reason_code });
  }
  if (reasons.some(([reason, count]) => (counts.get(reason) ?? 0) > count)) return null;
  return { status, rejected, received, reasons: reasons.sort(([a], [b]) => a.localeCompare(b)), examples };
}
