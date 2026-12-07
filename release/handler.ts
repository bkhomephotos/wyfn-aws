import { createPublicKey } from 'node:crypto';
import { createRequire } from 'node:module';
import { decide, type Ledger, type ReleaseConfig } from './decide';
import type { PasskeyKey, Slot } from './grantSpec';

// The release function's Lambda handler. Invoked only by the worker's instance role (the function's resource
// policy), through the VPC's Lambda endpoint (whose endpoint policy allows only this function). The AWS SDK v3 that
// ships with the Node.js 22 Lambda runtime is used; nothing is bundled but this code.
//
//   in   { grant: "wyfng1.…" }
//   out  { ok: true, card: { number, expMonth, expYear, cvv, name, street, zip } } | { ok: false, why }
//
// Logs: one line per decision with the grant's order reference, slot, amount and a jti prefix. Never a card value,
// never the grant itself. The card secret is decrypted with the card KMS key, which only this function's role may
// use; CloudTrail alarms on any other principal's decrypt.

interface CardSecret {
  number: string;
  expMonth: string;
  expYear: string;
  cvv?: string | null;
  name: string;
  street: string;
  zip: string;
}

const TABLE = process.env.LEDGER_TABLE ?? 'wyfn-release';

/**
 * The AWS SDK v3 that the Node.js 22 runtime provides, loaded with `require` (which honors the runtime's NODE_PATH,
 * where Lambda keeps it; a bundled dynamic import() may not find it: Fable, Dec 3, 2026). Lazily, so tests of
 * decide.ts never need it. In the CommonJS bundle `require` exists; under tsx (ESM) createRequire stands in.
 */
function sdk(name: string): Record<string, new (x?: unknown) => unknown> {
  const req = typeof require === 'function' ? require : createRequire(import.meta.url);
  return req(name) as Record<string, new (x?: unknown) => unknown>;
}

async function aws() {
  return { ddb: sdk('@aws-sdk/client-dynamodb'), sm: sdk('@aws-sdk/client-secrets-manager'), kms: sdk('@aws-sdk/client-kms') };
}

async function loadConfig(db: { send: (c: unknown) => Promise<unknown> }, ddb: Record<string, new (x: unknown) => unknown>): Promise<ReleaseConfig> {
  const out = (await db.send(new ddb.GetItemCommand({ TableName: TABLE, Key: { pk: { S: 'config' } }, ConsistentRead: true }))) as { Item?: { body?: { S?: string } } };
  const raw = JSON.parse(out.Item?.body?.S ?? 'null') as {
    killSwitch: boolean; attended: boolean; normalMaxCents: number; perHour: number; perDayCents: number; hours: { start: string; end: string } | null;
    slots: Record<Slot, { enabled: boolean }>; acceptTestGrants: boolean; sitePublicKeySpki: string; passkeys: PasskeyKey[]; rp: { origin: string; rpId: string };
  } | null;
  if (!raw) throw new Error('no release config');
  return { ...raw, sitePublicKey: createPublicKey({ key: Buffer.from(raw.sitePublicKeySpki, 'base64'), format: 'der', type: 'spki' }) };
}

/**
 * The ledger's one DynamoDB transaction for a release, as plain data (tested without DynamoDB). Every item is
 * conditional except the release log; any failed condition cancels the whole transaction, so nothing is recorded.
 * The approval item (last, index 4): a first use creates `approval#<id>` with the slot it released and uses = 1, and
 * only if it does not exist. The backup use (an approval with `backup: true`, attempt + 1, Dec 5, 2026) updates that
 * same item to uses = 2, and only if it exists with uses = 1: one retry, once. Until Dec 7, 2026 only on a DIFFERENT
 * slot; since then on either card (BK: a card refused by its bank's fraud check or out of credit, the filing settled as
 * not charged from Wyoming's record, shouldn't need his approval again for the same card). Still at most two releases
 * per approval, as before.
 * Items written before Dec 5, 2026 carry no slot or use count, so a backup use of them fails closed.
 */
export function ledgerItems(table: string, r: Parameters<Ledger['record']>[0]): unknown[] {
  const items: unknown[] = [
    { Put: { TableName: table, Item: { pk: { S: `jti#${r.jti}` }, ref: { S: r.ref }, slot: { S: r.slot }, cents: { N: String(r.amountCents) }, at: { S: r.at } }, ConditionExpression: 'attribute_not_exists(pk)' } },
    { Update: { TableName: table, Key: { pk: { S: `hour#${r.hourKey}` } }, UpdateExpression: 'ADD n :one', ConditionExpression: 'attribute_not_exists(n) OR n < :max', ExpressionAttributeValues: { ':one': { N: '1' }, ':max': { N: String(r.perHour) } } } },
    { Update: { TableName: table, Key: { pk: { S: `day#${r.dayKey}` } }, UpdateExpression: 'ADD cents :c', ConditionExpression: 'attribute_not_exists(cents) OR cents <= :room', ExpressionAttributeValues: { ':c': { N: String(r.amountCents) }, ':room': { N: String(r.perDayCents - r.amountCents) } } } },
    // The release log the alert parser matches card alerts against, independently of the site.
    { Put: { TableName: table, Item: { pk: { S: `release#${r.at}#${r.jti.slice(0, 8)}` }, gsi: { S: 'release' }, slot: { S: r.slot }, cents: { N: String(r.amountCents) }, at: { S: r.at }, ref: { S: r.ref } } } },
  ];
  if (r.approvalId && r.approvalUse === 'backup') {
    items.push({
      Update: {
        TableName: table,
        Key: { pk: { S: `approval#${r.approvalId}` } },
        UpdateExpression: 'SET #uses = :two, #bslot = :slot, #bat = :at',
        ConditionExpression: 'attribute_exists(pk) AND attribute_exists(#slot) AND attribute_exists(#uses) AND #uses = :one',
        ExpressionAttributeNames: { '#uses': 'uses', '#slot': 'slot', '#bslot': 'backupSlot', '#bat': 'backupAt' },
        ExpressionAttributeValues: { ':one': { N: '1' }, ':two': { N: '2' }, ':slot': { S: r.slot }, ':at': { S: r.at } },
      },
    });
  } else if (r.approvalId) {
    items.push({ Put: { TableName: table, Item: { pk: { S: `approval#${r.approvalId}` }, at: { S: r.at }, slot: { S: r.slot }, uses: { N: '1' } }, ConditionExpression: 'attribute_not_exists(pk)' } });
  }
  return items;
}

export function dynamoLedger(db: { send: (c: unknown) => Promise<unknown> }, ddb: Record<string, new (x: unknown) => unknown>): Ledger {
  return {
    async record(r) {
      // A backup use is only ever recorded against an approval id; anything else is a bug, refused here.
      if (r.approvalUse === 'backup' && !r.approvalId) return { ok: false, why: 'ledger write failed' };
      const items = ledgerItems(TABLE, r);
      if (r.perDayCents - r.amountCents < 0) return { ok: false, why: 'daily limit reached' };
      try {
        await db.send(new ddb.TransactWriteItemsCommand({ TransactItems: items }));
        return { ok: true };
      } catch (err) {
        const reasons = (err as { CancellationReasons?: { Code?: string }[] }).CancellationReasons?.map((x) => x.Code) ?? [];
        const which = ['grant already used', 'hourly limit reached', 'daily limit reached', 'release log', 'approval already used'];
        const i = reasons.findIndex((c) => c === 'ConditionalCheckFailed');
        return { ok: false, why: i >= 0 ? which[i] : 'ledger write failed' };
      }
    },
  };
}

export async function handler(event: { grant?: unknown }): Promise<{ ok: boolean; why?: string; card?: CardSecret }> {
  const { ddb, sm } = await aws();
  const db = new ddb.DynamoDBClient({}) as { send: (c: unknown) => Promise<unknown> };
  const secrets = new sm.SecretsManagerClient({}) as { send: (c: unknown) => Promise<{ SecretString?: string }> };
  // The card is read before the ledger records the release: a card with no security code (no session from
  // card-session.sh) is refused without using up the grant or BK's approval (Fable, Dec 3, 2026).
  let card: CardSecret | null = null;
  const ready = async (slot: Slot): Promise<string | null> => {
    const secret = await secrets.send(new sm.GetSecretValueCommand({ SecretId: `wyfn/card/${slot}` }));
    const c = JSON.parse(secret.SecretString ?? '{}') as CardSecret;
    if (!c.number) return `no card stored for ${slot}`;
    if (!c.cvv) c.cvv = await sessionCvv(db, ddb, slot);
    if (!c.cvv) return `no security code session for ${slot}: run card-session.sh`;
    card = c;
    return null;
  };
  let decision;
  try {
    decision = await decide(event?.grant, await loadConfig(db, ddb), dynamoLedger(db, ddb), new Date(), ready);
  } catch (err) {
    console.log(JSON.stringify({ decision: 'refused', why: 'release function error', error: err instanceof Error ? err.name : 'error' }));
    return { ok: false, why: 'release function error' };
  }
  if (!decision.ok) {
    console.log(JSON.stringify({ decision: 'refused', why: decision.why }));
    return { ok: false, why: decision.why };
  }
  const g = decision.claims;
  if (!card) return { ok: false, why: 'release function error' };
  console.log(JSON.stringify({ decision: 'released', ref: g.ref, slot: g.slot, cents: g.amountCents, attempt: g.attempt, jti: g.jti.slice(0, 6), authority: g.authority }));
  return { ok: true, card };
}

/**
 * The attended pilot's security code, when the card's secret holds none: BK enters it for a session with
 * scripts/card-session.sh. It is stored KMS-encrypted with an expiry and is useless after it; no expiry, no code.
 */
async function sessionCvv(db: { send: (c: unknown) => Promise<unknown> }, ddb: Record<string, new (x: unknown) => unknown>, slot: Slot): Promise<string | null> {
  const { kms } = await aws();
  const out = (await db.send(new ddb.GetItemCommand({ TableName: TABLE, Key: { pk: { S: `cvv#${slot}` } }, ConsistentRead: true }))) as { Item?: { blob?: { B?: Uint8Array }; expiresAt?: { N?: string } } };
  const exp = Number(out.Item?.expiresAt?.N ?? 0);
  if (!out.Item?.blob?.B || exp * 1000 <= Date.now()) return null;
  const client = new kms.KMSClient({}) as { send: (c: unknown) => Promise<{ Plaintext?: Uint8Array }> };
  const plain = await client.send(new kms.DecryptCommand({ CiphertextBlob: out.Item.blob.B, EncryptionContext: { purpose: 'wyfn-cvv-session', slot } }));
  return plain.Plaintext ? Buffer.from(plain.Plaintext).toString('utf8') : null;
}
