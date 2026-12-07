import type { KeyObject } from 'node:crypto';
import { approvalMatchesGrant, approvalUse, verifyGrant, verifyPasskeyApproval, type GrantClaims, type PasskeyKey, type Slot } from './grantSpec';

// The release function's decision, pure. It is the only code in either account that can decrypt a card, and it
// trusts nothing it is told: the site's grant is checked here against the site's PUBLIC key (the site cannot decrypt;
// this function cannot sign), and every limit below is this account's own, kept in DynamoDB, changeable only by BK
// through the AWS console. A compromised site or worker can't raise any of them.
//
// Refuses, in this order: kill switch; bad, altered, expired or over-long grant; a test-mode grant on live cards; a
// disabled card slot; a total over Wyoming's online maximum; any automatic grant until the legal review
// (UNATTENDED_FILING_CLEARED), and after it one over the automatic limit or in the attended pilot; an approval that is not BK's passkey over exactly this payment, or that is reused (an approval with
// backup: true may release once more, for attempt + 1 on the OTHER card: the one retry after a refusal, Dec 5, 2026); outside payment
// hours; a reused grant id; the hourly count or daily total reached. Only then: the card for that one slot.

/** Wyoming e-files a license tax of at most $500; at 2.4% that is $512.00 at checkout. Nothing above is ever released. */
export const ONLINE_MAX_TOTAL_CENTS = 51_200;
export const ONLINE_MAX_STATE_FEE_CENTS = 50_000;
/** BK's automatic limit, fee included. The stored setting may be lower, never higher. */
export const AUTOMATIC_CEILING_CENTS = 6_500;

export interface ReleaseConfig {
  killSwitch: boolean;
  /** Every grant needs BK's passkey approval (the attended pilot). */
  attended: boolean;
  normalMaxCents: number;
  perHour: number;
  perDayCents: number;
  /** New York time, "HH:MM". null: any time. */
  hours: { start: string; end: string } | null;
  slots: Record<Slot, { enabled: boolean }>;
  /** Test-mode grants (Stripe test orders) are refused unless this is on, and it is never on with real cards stored. */
  acceptTestGrants: boolean;
  /** The site's grant-signing PUBLIC key. */
  sitePublicKey: KeyObject;
  /** BK's passkeys, registered here by BK (never taken from the site at run time). */
  passkeys: PasskeyKey[];
  rp: { origin: string; rpId: string };
}

export interface Ledger {
  /**
   * Records the release atomically, or refuses: the grant id unused, this hour's count under `perHour`, today's total
   * plus `amountCents` within `perDayCents`, and the approval (if any): its first use unused; its backup use only
   * after exactly one first use (Dec 5, 2026; for another slot only until Dec 7, 2026, on either card since). All or nothing.
   */
  record(r: { jti: string; approvalId: string | null; approvalUse: 'first' | 'backup' | null; hourKey: string; dayKey: string; amountCents: number; perHour: number; perDayCents: number; slot: Slot; ref: string; at: string }): Promise<{ ok: true } | { ok: false; why: string }>;
}

export type Decision = { ok: true; claims: GrantClaims } | { ok: false; why: string };

const nyParts = (now: Date) => {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/New_York', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(now);
  const g = (t: string) => f.find((p) => p.type === t)!.value;
  return { day: `${g('year')}-${g('month')}-${g('day')}`, hour: g('hour') === '24' ? '00' : g('hour'), minute: g('minute') };
};

/**
 * Fully unattended filing (an automatic grant, with no passkey approval of that one payment) waits for BK's attorney's
 * review of the delegated "I Certify" (BK, Dec 3, 2026: "Do not enable unattended filing pending legal review"). While
 * false, this function refuses every automatic grant whatever the stored settings say, and "attended" must be true. A
 * code change BK asks for, uploaded by him; the site has the same lock (config.ts UNATTENDED_FILING_CLEARED).
 */
export const UNATTENDED_FILING_CLEARED = false;

/** The attended pilot's daily ceiling: a rule here, not only a setting (Fable, Dec 3, 2026). $200 until Dec 5, 2026,
 *  then $1,000 (BK), then $5,000 from Dec 6, 2026 (BK: the backlog; every payment still needs his passkey approval,
 *  checked here); the daily limit itself is perDayCents in the config item (scripts/day-limit.sh). */
export const PILOT_DAY_CENTS = 500_000;
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;

/**
 * Problems with the stored settings: any one refuses every grant. Every switch must be there and be a real true or
 * false: the settings are pasted by hand (BK-SETUP 11), and a missing or misspelt "attended" or "hours" must never
 * read as off (Fable, Dec 3, 2026: a config without them released a card for an automatic grant at 3 AM).
 */
export function configProblems(c: ReleaseConfig, unattendedCleared = UNATTENDED_FILING_CLEARED): string[] {
  const p: string[] = [];
  for (const k of ['killSwitch', 'attended', 'acceptTestGrants'] as const) if (typeof c[k] !== 'boolean') p.push(`${k} must be true or false`);
  if (c.hours !== null && !(c.hours && typeof c.hours === 'object' && HHMM.test(String(c.hours.start)) && HHMM.test(String(c.hours.end)) && c.hours.start < c.hours.end)) p.push('hours must be null or HH:MM with start before end');
  for (const slot of ['debit', 'chase'] as const) if (typeof c.slots?.[slot]?.enabled !== 'boolean') p.push(`slots.${slot}.enabled must be true or false`);
  if (!Array.isArray(c.passkeys)) p.push('passkeys must be a list');
  if (!c.rp || typeof c.rp.origin !== 'string' || typeof c.rp.rpId !== 'string') p.push('rp must name the origin and rpId');
  if (c.attended === true && c.perDayCents > PILOT_DAY_CENTS) p.push(`attended (the pilot) caps perDayCents at ${PILOT_DAY_CENTS}`);
  if (!unattendedCleared && c.attended !== true) p.push('attended must be true until the legal review of unattended filing');
  if (!Number.isInteger(c.normalMaxCents) || c.normalMaxCents < 0 || c.normalMaxCents > AUTOMATIC_CEILING_CENTS) p.push('normalMaxCents out of range');
  if (!Number.isInteger(c.perHour) || c.perHour < 0 || c.perHour > 30) p.push('perHour out of range');
  if (!Number.isInteger(c.perDayCents) || c.perDayCents < 0 || c.perDayCents > 500_000) p.push('perDayCents out of range');
  if (c.sitePublicKey.asymmetricKeyType !== 'ed25519') p.push('site key is not Ed25519');
  return p;
}

/**
 * `ready`: asked after every rule passed and before the ledger records anything, whether the card can actually be
 * handed over (its security code is there); its "no" refuses without using up the grant or the approval.
 */
export async function decide(
  token: unknown,
  c: ReleaseConfig,
  ledger: Ledger,
  now: Date,
  ready: (slot: Slot) => Promise<string | null> = async () => null,
  /** Only tests pass true, to keep testing the rules that apply after the legal review. The handler never passes it. */
  unattendedCleared = UNATTENDED_FILING_CLEARED,
): Promise<Decision> {
  const problems = configProblems(c, unattendedCleared);
  if (problems.length) return { ok: false, why: `release config invalid: ${problems.join('; ')}` };
  if (c.killSwitch) return { ok: false, why: 'kill switch is on' };
  const nowS = Math.floor(now.getTime() / 1000);
  const v = verifyGrant(token, c.sitePublicKey, nowS);
  if (!v.ok) return { ok: false, why: v.why };
  const g = v.claims;
  if (g.mode === 'test' && !c.acceptTestGrants) return { ok: false, why: 'test-mode grant refused' };
  if (!c.slots[g.slot]?.enabled) return { ok: false, why: `card slot ${g.slot} is switched off` };
  if (g.amountCents > ONLINE_MAX_TOTAL_CENTS || g.stateFeeCents > ONLINE_MAX_STATE_FEE_CENTS) return { ok: false, why: 'over Wyoming’s online maximum' };

  let approvalId: string | null = null;
  let use: 'first' | 'backup' | null = null;
  if (g.authority === 'automatic') {
    if (!unattendedCleared) return { ok: false, why: 'unattended filing waits for the legal review: every payment needs BK’s approval' };
    if (c.attended) return { ok: false, why: 'attended mode: every payment needs BK’s approval' };
    if (g.amountCents > c.normalMaxCents) return { ok: false, why: 'over the automatic limit without an approval' };
  } else {
    const a = g.approval!;
    const mismatch = approvalMatchesGrant(g, nowS);
    if (mismatch) return { ok: false, why: mismatch };
    if (g.amountCents > c.normalMaxCents && a.payload.scope !== 'exception') return { ok: false, why: 'an over-limit payment needs an over-limit approval' };
    const bad = verifyPasskeyApproval(a, c.passkeys, c.rp);
    if (bad) return { ok: false, why: `approval: ${bad}` };
    approvalId = a.payload.id;
    use = approvalUse(g);
    if (!use) return { ok: false, why: 'approval is for another attempt' };
  }

  const ny = nyParts(now);
  if (c.hours) {
    const t = `${ny.hour}:${ny.minute}`;
    if (t < c.hours.start || t >= c.hours.end) return { ok: false, why: 'outside payment hours' };
  }
  const notReady = await ready(g.slot);
  if (notReady) return { ok: false, why: notReady };
  const recorded = await ledger.record({ jti: g.jti, approvalId, approvalUse: use, hourKey: `${ny.day}T${ny.hour}`, dayKey: ny.day, amountCents: g.amountCents, perHour: c.perHour, perDayCents: c.perDayCents, slot: g.slot, ref: g.ref, at: now.toISOString() });
  if (!recorded.ok) return { ok: false, why: recorded.why };
  return { ok: true, claims: g };
}

/** In-memory ledger with the same all-or-nothing rules, for tests. */
export class MemoryLedger implements Ledger {
  jtis = new Set<string>();
  /** Approval id → the slot of its first release and how many releases it made (1, or 2 with its backup use). */
  approvals = new Map<string, { slot: Slot; uses: number }>();
  hours = new Map<string, number>();
  days = new Map<string, number>();
  releases: { jti: string; slot: Slot; amountCents: number; at: string; ref: string }[] = [];
  async record(r: Parameters<Ledger['record']>[0]): Promise<{ ok: true } | { ok: false; why: string }> {
    if (this.jtis.has(r.jti)) return { ok: false, why: 'grant already used' };
    if (r.approvalId) {
      const seen = this.approvals.get(r.approvalId);
      // The backup use: once, after exactly one first use, on either card (Dec 7, 2026; the other card only before).
      if (r.approvalUse === 'backup' ? !seen || seen.uses !== 1 : seen) return { ok: false, why: 'approval already used' };
    }
    if ((this.hours.get(r.hourKey) ?? 0) + 1 > r.perHour) return { ok: false, why: 'hourly limit reached' };
    if ((this.days.get(r.dayKey) ?? 0) + r.amountCents > r.perDayCents) return { ok: false, why: 'daily limit reached' };
    this.jtis.add(r.jti);
    if (r.approvalId) this.approvals.set(r.approvalId, r.approvalUse === 'backup' ? { ...this.approvals.get(r.approvalId)!, uses: 2 } : { slot: r.slot, uses: 1 });
    this.hours.set(r.hourKey, (this.hours.get(r.hourKey) ?? 0) + 1);
    this.days.set(r.dayKey, (this.days.get(r.dayKey) ?? 0) + r.amountCents);
    this.releases.push({ jti: r.jti, slot: r.slot, amountCents: r.amountCents, at: r.at, ref: r.ref });
    return { ok: true };
  }
}
