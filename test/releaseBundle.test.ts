// The release function as it is uploaded to Lambda: one CommonJS file built from release/handler.ts (npm run
// build:release), the AWS SDK left to the Node.js 22 runtime. The bundle must load and export `handler`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('the release bundle builds, loads, exports handler, and leaves the AWS SDK to the runtime', () => {
  execFileSync('npm', ['run', '--silent', 'build:release'], { cwd: root, stdio: 'pipe' });
  const file = `${root}dist/release/handler.js`;
  const src = readFileSync(file, 'utf8');
  assert.ok(src.length < 60_000, 'small enough to read');
  assert.match(src, /import\("@aws-sdk\/client-dynamodb"\)/, 'the SDK is imported at run time, not bundled');
  assert.doesNotMatch(src, /DynamoDBClient\s*=\s*class/, 'no bundled SDK');
  const mod = createRequire(import.meta.url)(file) as { handler?: unknown };
  assert.equal(typeof mod.handler, 'function');
});
