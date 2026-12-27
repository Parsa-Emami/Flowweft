// SPDX-License-Identifier: Apache-2.0
import { cp, lstat, mkdir, mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { checksums, cleanRevision, json, regularFiles, root, withWebBuild } from './release-source.mjs';

// Preserve the CI web-only layout and its explicit scope. It is never the product release.
const revision = cleanRevision();
const dist = join(root, 'dist');
await mkdir(dist, { recursive: true });
if (!(await lstat(dist)).isDirectory()) throw new Error('Expected a local dist directory.');
const staged = await mkdtemp(join(dist, '.web-release-'));
try {
  await withWebBuild(revision, async ({ source, web }) => {
    await cp(web, join(staged, 'web'), { recursive: true });
    for (const name of ['scripts/serve-web.mjs', 'apps/web/src/lib/runtime-config.mjs',
      'apps/web/src/lib/local-readiness.mjs', 'ops/web', 'LICENSE', 'NOTICE']) {
      await cp(join(source, name), join(staged, name), { recursive: true });
    }
    await cp(join(source, 'docs/engineering/WEB_RUNBOOK.md'), join(staged, 'README.md'));
    await writeFile(join(staged, 'release.json'), json({
      sourceCommit: revision.source_commit, dirty: false, scope: 'web-foundation', engineReady: false,
    }));
    await writeFile(join(staged, 'SHA256SUMS.txt'), checksums(await regularFiles(staged)));
  });
  const output = join(dist, 'release');
  await rm(output, { recursive: true, force: true });
  await rename(staged, output);
} finally {
  await rm(staged, { recursive: true, force: true });
}
console.log('Packaged web-only release; source dirty=false; engineReady=false');
