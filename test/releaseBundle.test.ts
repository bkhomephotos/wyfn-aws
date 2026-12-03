// The release function as it is uploaded to Lambda: one CommonJS file built from release/handler.ts (npm run
// build:release), the AWS SDK left to the Node.js 22 runtime. The bundle must load and export `handler`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

test('the release bundle builds, loads, exports handler, and leaves the AWS SDK to the runtime', () => {
  execFileSync('npm', ['run', '--silent', 'build:release'], { cwd: root, stdio: 'pipe' });
  const file = `${root}dist/release/handler.js`;
  const src = readFileSync(file, 'utf8');
  assert.ok(src.length < 60_000, 'small enough to read');
  assert.doesNotMatch(src, /import\("@aws-sdk/, 'the SDK is not loaded by import(), which may miss the runtime’s NODE_PATH');
  assert.doesNotMatch(src, /DynamoDBClient\s*=\s*class/, 'no bundled SDK');
  const mod = createRequire(import.meta.url)(file) as { handler?: unknown };
  assert.equal(typeof mod.handler, 'function');
});

test('in a Lambda-like layout (the SDK only on NODE_PATH, the bundle alone in its folder) the handler finds the SDK and answers', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wyfn-lambda-'));
  try {
    // A stand-in SDK on NODE_PATH: DynamoDB holds no settings, so the handler must refuse, cleanly.
    for (const [name, body] of [
      ['client-dynamodb', 'class C { constructor(x) { this.x = x; } } exports.DynamoDBClient = class { async send() { return {}; } }; exports.GetItemCommand = C; exports.TransactWriteItemsCommand = C;'],
      ['client-secrets-manager', 'exports.SecretsManagerClient = class { async send() { return { SecretString: "{}" }; } }; exports.GetSecretValueCommand = class { constructor(x) { this.x = x; } };'],
      ['client-kms', 'exports.KMSClient = class { async send() { return {}; } }; exports.DecryptCommand = class { constructor(x) { this.x = x; } };'],
    ]) {
      mkdirSync(join(dir, 'sdk', '@aws-sdk', name), { recursive: true });
      writeFileSync(join(dir, 'sdk', '@aws-sdk', name, 'index.js'), body);
    }
    mkdirSync(join(dir, 'task'));
    copyFileSync(`${root}dist/release/handler.js`, join(dir, 'task', 'handler.js'));
    const out = execFileSync(process.execPath, ['-e', 'require("./handler.js").handler({ grant: "x" }).then((r) => process.stdout.write("\\n" + JSON.stringify(r)))'], {
      cwd: join(dir, 'task'),
      env: { PATH: process.env.PATH ?? '', NODE_PATH: join(dir, 'sdk') },
      encoding: 'utf8',
    });
    // Its own log line comes first (one JSON line per decision); the answer is the last line.
    const lines = out.trim().split('\n');
    assert.deepEqual(JSON.parse(lines.at(-1)!), { ok: false, why: 'release function error' });
    assert.deepEqual(JSON.parse(lines[0]), { decision: 'refused', why: 'release function error', error: 'Error' }, 'no settings: refused, logged without detail');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
