/**
 * §8.4 — time windows. The grammar, the zone rule, what a window covers, the
 * intersection a relying party evaluates on each authorization, and the §8.3
 * containment the Policy Authority's gate applies.
 *
 * Instants are fixed and named by their UTC weekday: 2026-11-23 is a Monday.
 */
import { describe, it, expect } from 'vitest';
import {
  parseWindow, validateWindows, validateZone, isWithin, assertWithinHours, hoursWithin, MAX_WINDOWS,
} from '../src/hours.js';
import { DenyError } from '../src/errors.js';

const denies = (code, fn) => {
  let caught = null;
  try { fn(); } catch (e) { caught = e; }
  expect(caught, 'expected a refusal').toBeInstanceOf(DenyError);
  expect(caught.code).toBe(code);
  return caught;
};
/** An instant in November 2026, UTC: day 23 is a Monday. */
const at = (day, hh, mm) => new Date(Date.UTC(2026, 10, day, hh, mm));
const MON = 23, TUE = 24, THU = 26, FRI = 27, SAT = 28, SUN = 29, NEXT_MON = 30;

describe('§8.4 — the window grammar', () => {
  it('parses the draft\'s own example', () => {
    expect(parseWindow('MO,TU,WE,TH,FR 08:00-18:00')).toEqual({ days: [0, 1, 2, 3, 4], start: 480, end: 1080 });
    expect(parseWindow('SA 09:00-13:00')).toEqual({ days: [5], start: 540, end: 780 });
  });
  for (const w of ['mo 08:00-18:00', 'Mo 08:00-18:00', 'MO,tu 08:00-18:00']) {
    it(`refuses a weekday not in uppercase: "${w}" (row 2)`, () =>
      expect(denies('ERR_HOURS_INVALID', () => parseWindow(w)).detail).toMatch(/uppercase/));
  }
  for (const [name, w] of [
    ['an hour of 24', 'MO 24:00-01:00'], ['a one-digit hour', 'MO 8:00-18:00'], ['minute 60', 'MO 08:60-09:00'],
    ['two spaces', 'MO  08:00-18:00'], ['a trailing space', 'MO 08:00-18:00 '], ['seconds', 'MO 08:00:00-18:00:00'],
    ['no days', ' 08:00-18:00'], ['an unknown day', 'XX 08:00-18:00'], ['a space after a comma', 'MO, TU 08:00-18:00'],
    ['an empty string', ''], ['a number', 800],
  ]) it(`refuses ${name}`, () => denies('ERR_HOURS_INVALID', () => parseWindow(w)));
  it('refuses a weekday twice in one window', () =>
    expect(denies('ERR_HOURS_INVALID', () => parseWindow('MO,TU,MO 08:00-09:00')).detail).toMatch(/twice/));
  it('an array carries 1 to 32 windows', () => {
    expect(validateWindows(Array(MAX_WINDOWS).fill('MO 08:00-09:00'), 'hours')).toHaveLength(32);
    denies('ERR_HOURS_INVALID', () => validateWindows([], 'hours'));
    denies('ERR_HOURS_INVALID', () => validateWindows(Array(33).fill('MO 08:00-09:00'), 'hours'));
    denies('ERR_HOURS_INVALID', () => validateWindows('MO 08:00-09:00', 'hours'));
  });
});

describe('§8.4 — the zone is a named IANA zone, never an offset', () => {
  for (const z of ['America/Denver', 'UTC', 'Europe/London', 'Asia/Kolkata']) {
    it(`accepts ${z}`, () => expect(validateZone(z, 'hours_zone')).toBe(z));
  }
  for (const [name, z] of [
    ['a numeric offset', '+05:00'], ['a compact offset', '-0500'], ['a name the database lacks', 'Mars/Olympus'],
    ['a name in the wrong case', 'america/denver'], ['an empty string', ''], ['a number', 7],
  ]) it(`refuses ${name}`, () => denies('ERR_HOURS_INVALID', () => validateZone(z, 'hours_zone')));
});

describe('§8.4 — what a window covers', () => {
  const inUtc = (w, t) => isWithin(validateWindows([w], 'hours'), 'UTC', t);
  it('start inclusive, end exclusive', () => {
    expect(inUtc('MO 08:00-18:00', at(MON, 8, 0))).toBe(true);
    expect(inUtc('MO 08:00-18:00', at(MON, 17, 59))).toBe(true);
    expect(inUtc('MO 08:00-18:00', at(MON, 18, 0))).toBe(false);
    expect(inUtc('MO 08:00-18:00', at(MON, 7, 59))).toBe(false);
    expect(inUtc('MO 08:00-18:00', at(TUE, 9, 0))).toBe(false);
  });
  it('an end earlier than its start runs past midnight; the day listed is the day it starts', () => {
    expect(inUtc('FR 22:00-02:00', at(FRI, 23, 0))).toBe(true);
    expect(inUtc('FR 22:00-02:00', at(SAT, 1, 59))).toBe(true);
    expect(inUtc('FR 22:00-02:00', at(SAT, 2, 0))).toBe(false);
    expect(inUtc('FR 22:00-02:00', at(FRI, 21, 59))).toBe(false);
    expect(inUtc('FR 22:00-02:00', at(THU, 23, 0))).toBe(false);
    expect(inUtc('FR 22:00-02:00', at(FRI, 1, 0))).toBe(false);
  });
  it('an end equal to its start covers the whole day from that time; 00:00-00:00 is the entire listed day', () => {
    expect(inUtc('SA 00:00-00:00', at(SAT, 0, 0))).toBe(true);
    expect(inUtc('SA 00:00-00:00', at(SAT, 23, 59))).toBe(true);
    expect(inUtc('SA 00:00-00:00', at(SUN, 0, 0))).toBe(false);
    expect(inUtc('SA 00:00-00:00', at(FRI, 23, 59))).toBe(false);
    expect(inUtc('SU 12:00-12:00', at(SUN, 12, 0))).toBe(true);
    expect(inUtc('SU 12:00-12:00', at(NEXT_MON, 11, 59))).toBe(true);
    expect(inUtc('SU 12:00-12:00', at(NEXT_MON, 12, 0))).toBe(false);
    expect(inUtc('SU 12:00-12:00', at(SUN, 11, 59))).toBe(false);
  });
  it('any one window of the array is enough', () => {
    const w = validateWindows(['MO,TU,WE,TH,FR 08:00-18:00', 'SA 09:00-13:00'], 'hours');
    expect(isWithin(w, 'UTC', at(SAT, 10, 0))).toBe(true);
    expect(isWithin(w, 'UTC', at(SAT, 14, 0))).toBe(false);
  });
  it('a named zone carries its daylight saving rules: the same UTC instant is in one week and out the week before', () => {
    const w = validateWindows(['MO,TU,WE,TH,FR 08:00-18:00'], 'allowed_hours');
    expect(isWithin(w, 'America/Denver', new Date('2026-03-09T14:59:00Z'))).toBe(true);   // 08:59 MDT
    expect(isWithin(w, 'America/Denver', new Date('2026-03-02T14:59:00Z'))).toBe(false);  // 07:59 MST
  });
  it('during the hour that repeats when daylight saving ends, the wall-clock time decides', () => {
    const w = validateWindows(['SU 01:00-02:00'], 'hours');
    expect(isWithin(w, 'America/Denver', new Date('2026-11-01T07:30:00Z'))).toBe(true);   // 01:30 MDT
    expect(isWithin(w, 'America/Denver', new Date('2026-11-01T08:30:00Z'))).toBe(true);   // 01:30 MST
  });
});

describe('§8.4 — the relying party evaluates both, on each authorization, against a trusted clock', () => {
  const template = { allowed_hours: ['MO,TU,WE,TH,FR 08:00-18:00'], allowed_hours_zone: 'UTC' };
  const policy = { hours: ['MO 09:00-12:00'], hours_zone: 'UTC' };
  it('neither present: no time constraint', () =>
    expect(() => assertWithinHours({ template: {}, policy: {}, now: at(SUN, 3, 0) })).not.toThrow());
  it('AllowedHours alone bounds the agent', () => {
    expect(() => assertWithinHours({ template, now: at(MON, 10, 0) })).not.toThrow();
    const e = denies('ERR_OUTSIDE_HOURS', () => assertWithinHours({ template, now: at(SAT, 10, 0) }));
    expect(e.detail).toMatch(/AllowedHours/);
  });
  it('the policy\'s Hours alone bounds the agent', () => {
    expect(() => assertWithinHours({ template: {}, policy, now: at(MON, 10, 0) })).not.toThrow();
    expect(denies('ERR_OUTSIDE_HOURS', () => assertWithinHours({ template: {}, policy, now: at(MON, 13, 0) })).detail)
      .toMatch(/Hours of the policy/);
  });
  it('the effective hours are the intersection: inside AllowedHours but outside Hours is refused', () => {
    expect(() => assertWithinHours({ template, policy, now: at(MON, 11, 0) })).not.toThrow();
    denies('ERR_OUTSIDE_HOURS', () => assertWithinHours({ template, policy, now: at(MON, 15, 0) }));
    denies('ERR_OUTSIDE_HOURS', () => assertWithinHours({ template, policy, now: at(TUE, 10, 0) }));
  });
  it('refuses without a time it can trust — even when no window is present, so a missing clock is never silent', () => {
    for (const now of [undefined, null, new Date(NaN), '2026-11-23T10:00:00Z', 1764000000000]) {
      denies('ERR_NO_TRUSTED_TIME', () => assertWithinHours({ template, policy, now }));
      denies('ERR_NO_TRUSTED_TIME', () => assertWithinHours({ template: {}, policy: null, now }));
    }
  });
});

describe('§8.3 — the Policy Authority\'s gate: Hours within AllowedHours, on local times', () => {
  const v = (ws) => validateWindows(ws, 'hours');
  it('contained', () => {
    expect(hoursWithin(v(['MO 09:00-17:00']), v(['MO,TU,WE,TH,FR 08:00-18:00']))).toBe(true);
    expect(hoursWithin(v(['FR 23:00-01:00']), v(['FR 22:00-02:00']))).toBe(true);
    expect(hoursWithin(v(['MO 00:00-00:00']), v(['MO 00:00-00:00']))).toBe(true);
  });
  it('not contained', () => {
    expect(hoursWithin(v(['SA 09:00-10:00']), v(['MO,TU,WE,TH,FR 08:00-18:00']))).toBe(false);
    expect(hoursWithin(v(['FR 23:00-01:00']), v(['FR 22:00-00:00']))).toBe(false);
    expect(hoursWithin(v(['MO 07:59-09:00']), v(['MO 08:00-18:00']))).toBe(false);
  });
});

// ── Through the certificate, the policy, the walk and the Registry ──────────
import { beforeAll } from 'vitest';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { Registry, newAgentId } from '../src/mint.js';
import { parseCertificate, parseTemplateExtension } from '../src/x509.js';
import {
  childOf, parentOf, templateOf, setInForcePolicy, reissueThroughRegistry, issueRaw,
} from '../src/scenarios.js';

const ALL_WEEK = 'MO,TU,WE,TH,FR,SA,SU 00:00-00:00';
const DAYS = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU'];
/** A whole UTC day three days from `t`'s: never `t` itself, nor the day before it. */
const notNow = (t) => `${DAYS[((t.getUTCDay() + 6) % 7 + 3) % 7]} 00:00-00:00`;

describe('§8.2, §11.4 — the members, in the certificate and in the policy', () => {
  let base, now;
  beforeAll(async () => { now = new Date(); base = await buildDefaultDocument({ now }); }, 30_000);
  const clone = () => JSON.parse(JSON.stringify(base));
  const run = (d) => runPipeline({ document: d, now });

  it('a template carrying AllowedHours and its zone is attested, issued, and read back', async () => {
    const d = clone();
    await reissueThroughRegistry(d, parentOf(d), { allowed_hours: [ALL_WEEK], allowed_hours_zone: 'UTC' }, { now });
    expect(templateOf(parentOf(d))).toMatchObject({ allowed_hours: [ALL_WEEK], allowed_hours_zone: 'UTC' });
  });
  it('the Registry\'s gate refuses only one of the pair, and a lowercase weekday', async () => {
    const d = clone();
    await expect(reissueThroughRegistry(d, parentOf(d), { allowed_hours: [ALL_WEEK] }, { now }))
      .rejects.toMatchObject({ code: 'ERR_HOURS_INVALID' });
    await expect(reissueThroughRegistry(d, parentOf(d), { allowed_hours: ['mo 08:00-18:00'], allowed_hours_zone: 'UTC' }, { now }))
      .rejects.toMatchObject({ code: 'ERR_HOURS_INVALID' });
  });
  it('the relying party refuses a certificate the CA signed with a lowercase weekday (§8.4)', async () => {
    const d = clone();
    await issueRaw(d, parentOf(d), { template: { allowed_hours: ['mo 08:00-18:00'], allowed_hours_zone: 'UTC' } });
    // issueRaw mints on its own clock, so validate at the time after it, not the captured one.
    const r = await runPipeline({ document: d, now: new Date() });
    expect([r.error_code, r.draft_section]).toEqual(['ERR_HOURS_INVALID', '8.4']);
  });
  it('the relying party refuses a certificate carrying AllowedHours without its zone (§8.2)', async () => {
    const d = clone();
    await issueRaw(d, parentOf(d), { template: { allowed_hours: [ALL_WEEK] } });
    expect((await runPipeline({ document: d, now: new Date() })).error_code).toBe('ERR_HOURS_INVALID');
  });
  it('a policy carrying Hours without HoursZone is refused', async () => {
    const d = clone();
    await setInForcePolicy(d, childOf(d).metadata.agent_id, { hours: [ALL_WEEK] });
    expect((await run(d)).error_code).toBe('ERR_HOURS_INVALID');
  });
  it('AllowedHours is a certificate field: a policy carrying it is refused', async () => {
    const d = clone();
    await setInForcePolicy(d, childOf(d).metadata.agent_id, { allowed_hours: [ALL_WEEK], allowed_hours_zone: 'UTC' });
    expect((await run(d)).error_code).toBe('ERR_IMMUTABLE_FIELD');
  });
  it('HoursZone must equal AllowedHoursZone where the template carries AllowedHours', async () => {
    const d = clone();
    const child = childOf(d);
    await reissueThroughRegistry(d, child, { allowed_hours: [ALL_WEEK], allowed_hours_zone: 'UTC' }, { now });
    await setInForcePolicy(d, child.metadata.agent_id, { hours: [ALL_WEEK], hours_zone: 'America/Denver' });
    const r = await run(d);
    expect([r.error_code, r.draft_section]).toEqual(['ERR_HOURS_ZONE_MISMATCH', '8.4']);
    await setInForcePolicy(d, child.metadata.agent_id, { hours: [ALL_WEEK], hours_zone: 'UTC' });
    expect((await run(d)).verdict).toBe('PASS');
  });
});

describe('§8.4 — the walk checks the acting agent, against the clock it is given', () => {
  let base, now;
  beforeAll(async () => { now = new Date(); base = await buildDefaultDocument({ now }); }, 30_000);
  const clone = () => JSON.parse(JSON.stringify(base));
  const run = (d) => runPipeline({ document: d, now });

  it('the acting agent (the one whose requested scopes are authorized) inside its hours passes', async () => {
    const d = clone();
    await setInForcePolicy(d, childOf(d).metadata.agent_id, { hours: [ALL_WEEK], hours_zone: 'UTC' });
    expect((await run(d)).verdict).toBe('PASS');
  });
  it('outside the Hours of its policy in force: refused, citing §8.4', async () => {
    const d = clone();
    await setInForcePolicy(d, childOf(d).metadata.agent_id, { hours: [notNow(now)], hours_zone: 'UTC' });
    const r = await run(d);
    expect([r.verdict, r.error_code, r.draft_section]).toEqual(['DENY', 'ERR_OUTSIDE_HOURS', '8.4']);
  });
  it('outside its template\'s AllowedHours: refused, whatever its policy says', async () => {
    const d = clone();
    const child = childOf(d);
    await reissueThroughRegistry(d, child, { allowed_hours: [notNow(now)], allowed_hours_zone: 'UTC' }, { now });
    await setInForcePolicy(d, child.metadata.agent_id, { hours: [ALL_WEEK], hours_zone: 'UTC' });
    expect((await run(d)).error_code).toBe('ERR_OUTSIDE_HOURS');
  });
  it('an ancestor outside its hours does not refuse its child\'s call: only the acting agent is checked', async () => {
    const d = clone();
    await setInForcePolicy(d, parentOf(d).metadata.agent_id, { hours: [notNow(now)], hours_zone: 'UTC' });
    expect((await run(d)).verdict).toBe('PASS');
  });
});

describe('§8.4, §8.3 — the Registry', () => {
  let now;
  beforeAll(() => { now = new Date(); });
  async function registryWithParent(parentChanges, childId) {
    const registry = await Registry.create({ now });
    const parent = { ...templateFor({ subject: newAgentId(), scopes: ['read:events'], canSpawn: [childId], maxChildren: 1,
      permittedOperations: ['spawn'], ttlSeconds: 86400 }), ...parentChanges };
    await registry.issue(await registry.attest(parent), { now });
    await registry.adoptPolicyFor(parent, { now });
    return { registry, parent };
  }
  it('refuses a spawn when the spawning parent is outside its hours, and audits the refusal', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent({ allowed_hours: [notNow(now)], allowed_hours_zone: 'UTC' }, childId);
    const attested = await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] }));
    await expect(registry.spawn({ attested, parent, now })).rejects.toMatchObject({ code: 'ERR_OUTSIDE_HOURS' });
    expect(registry.audit.chain.at(-1)).toMatchObject({ outcome: 'DENIED' });
  });
  it('spawns when the parent is inside its hours', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent({ allowed_hours: [ALL_WEEK], allowed_hours_zone: 'UTC' }, childId);
    const attested = await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] }));
    const child = await registry.spawn({ attested, parent, now });
    expect(parseTemplateExtension(parseCertificate(child.cert_pem)).subject).toBe(childId);
  });
  it('the Policy Authority\'s gate refuses Hours outside AllowedHours (§8.3 SHOULD), and a zone that differs', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent(
      { allowed_hours: ['MO,TU,WE,TH,FR 08:00-18:00'], allowed_hours_zone: 'UTC' }, childId);
    const body = (hours, zone) => ({ subject: parent.subject, owner: parent.owner, org_id: parent.org_id,
      scopes: ['read:events'], version: 2, issued_at: now.toISOString(), hours, hours_zone: zone });
    await expect(registry.adoptPolicy(body(['SA 09:00-10:00'], 'UTC'), { template: parent, now }))
      .rejects.toMatchObject({ code: 'ERR_HOURS_EXCEED_TEMPLATE' });
    await expect(registry.adoptPolicy(body(['MO 09:00-10:00'], 'Europe/London'), { template: parent, now }))
      .rejects.toMatchObject({ code: 'ERR_HOURS_ZONE_MISMATCH' });
    const ok = await registry.adoptPolicy(body(['MO 09:00-10:00'], 'UTC'), { template: parent, now });
    expect(ok.body.hours).toEqual(['MO 09:00-10:00']);
  });
});
