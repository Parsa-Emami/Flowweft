// The web launcher smoke and C30 browser journey must succeed independently.
const markers = [
  'C30_PREVIEWS_OK',
  'C30_INTERRUPT_RECOVERY_OK',
  'C30_RESTART_OK',
  'C30_RESTORE_REPAIR_OK',
];

export function validateJourney(report) {
  const fail = () => { throw new Error('Clean clone did not complete the C30 journey.'); };
  if (!report || report.errors?.length !== 0 || report.stats?.expected !== 1 ||
      report.stats?.skipped !== 0 || report.stats?.flaky !== 0 || report.stats?.unexpected !== 0) fail();
  const specs = [];
  function visit(suite) {
    if (!Array.isArray(suite?.specs) || !Array.isArray(suite?.suites ?? [])) fail();
    specs.push(...suite.specs);
    for (const child of suite.suites ?? []) visit(child);
  }
  if (!Array.isArray(report.suites)) fail();
  report.suites.forEach(visit);
  if (specs.length !== 1 || !specs[0].ok || !/(^|\/)clone-to-value\.spec\.ts$/.test(specs[0].file) ||
      specs[0].tests?.length !== 1) fail();
  const test = specs[0].tests[0];
  const run = test.results?.[0];
  if (test.expectedStatus !== 'passed' || test.status !== 'expected' || test.results?.length !== 1 ||
      run?.status !== 'passed' || run.retry !== 0 || run.errors?.length !== 0 || !Array.isArray(run.stdout)) fail();
  const stages = run.stdout.map(part => part.text ?? '').join('').split(/\r?\n/).filter(line => line.startsWith('C30_'));
  if (stages.length !== markers.length || stages.some((stage, index) => stage !== markers[index])) fail();
  return { passed: true, stages };
}
