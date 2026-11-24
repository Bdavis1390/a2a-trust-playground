/**
 * Row 3 — §9.4, §11.6, §11.7: the time of attestation.
 *
 * The Registry records when it first verifies both signatures of a template,
 * and validates the Owner and Policy Authority certificates as of that time at
 * every later issuance, a renewal included. A signer revoked before that time,
 * or revoked for key compromise with a compromise date at or before it, makes
 * the attestation invalid; a key compromise with no invalidity date dates from
 * before every attestation. The relying party's walk, which verifies policy
 * and grant signatures itself and cannot authenticate a time the document
 * states, validates the signers as of its own clock.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry, newAgentId, AUTHORITY_VALIDITY_SECONDS } from '../src/mint.js';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { parseCertificate, serialHex } from '../src/x509.js';
import { validateSignerList, SIGNER_REVOCATION_REASONS } from '../src/bounds.js';
import { spawnAcrossOrganizations } from '../src/scenarios.js';
import { DenyError } from '../src/errors.js';

const MIN = 60_000;
const iso = (t) => new Date(t).toISOString();
const template = () => templateFor({ subject: newAgentId(), scopes: ['read:events'], ttlSeconds: 3600 });

describe('§9.4 — the Registry validates signers as of the time of attestation', () => {
  let t0;
  beforeAll(() => { t0 = new Date(); });

  it('a renewal after the signer certificates expire still issues: they were valid when it was attested', async () => {
    const registry = await Registry.create({ now: t0 });
    const attested = await registry.attest(template());
    await registry.issue(attested, { now: t0 });
    const later = new Date(t0.getTime() + (AUTHORITY_VALIDITY_SECONDS + 3600) * 1000);
    const renewed = await registry.issue(attested, { now: later });
    expect(parseCertificate(renewed.cert_pem).notBefore.value.getTime()).toBe(Math.floor(later.getTime() / 1000) * 1000);
    expect(await registry.timeOfAttestation(attested)).toEqual(t0);
  });
  it('a template first verified after the signer certificates expired is refused', async () => {
    const registry = await Registry.create({ now: t0 });
    const attested = await registry.attest(template());
    const later = new Date(t0.getTime() + (AUTHORITY_VALIDITY_SECONDS + 3600) * 1000);
    await expect(registry.issue(attested, { now: later })).rejects.toMatchObject({ code: 'ERR_AUTHORITY_CHAIN' });
    expect(await registry.timeOfAttestation(attested)).toBeNull();
  });

  const renewalAfter = async (entry) => {
    const registry = await Registry.create({ now: t0 });
    const attested = await registry.attest(template());
    await registry.issue(attested, { now: t0 });
    registry.revokeSigner('owner', entry);
    return registry.issue(attested, { now: new Date(t0.getTime() + 60 * MIN) });
  };
  it('a signer revoked after the attestation, not for key compromise, does not end the agents under it', async () =>
    expect(await renewalAfter({ revoked_at: iso(t0.getTime() + 30 * MIN), reason: 'superseded' })).toHaveProperty('cert_pem'));
  it('a signer revoked before the attestation makes it invalid', async () => {
    const registry = await Registry.create({ now: t0 });
    const attested = await registry.attest(template());
    registry.revokeSigner('pa', { revoked_at: iso(t0.getTime() - MIN), reason: 'superseded' });
    const e = await registry.issue(attested, { now: t0 }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_SIGNER_REVOKED' });
    expect(e.detail).toMatch(/Policy Authority/);
  });
  it('key compromise with an invalidity date after the attestation: the attestation stands', async () =>
    expect(await renewalAfter({ revoked_at: iso(t0.getTime() + 30 * MIN), reason: 'keyCompromise',
      invalidity_date: iso(t0.getTime() + 10 * MIN) })).toHaveProperty('cert_pem'));
  it('key compromise with an invalidity date at the attestation: invalid', async () =>
    expect(renewalAfter({ revoked_at: iso(t0.getTime() + 30 * MIN), reason: 'keyCompromise', invalidity_date: iso(t0) }))
      .rejects.toMatchObject({ code: 'ERR_SIGNER_REVOKED' }));
  it('key compromise with NO invalidity date dates from before every attestation the key made', async () => {
    const e = await renewalAfter({ revoked_at: iso(t0.getTime() + 30 * MIN), reason: 'keyCompromise' }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_SIGNER_REVOKED' });
    expect(e.detail).toMatch(/no invalidity date/);
  });
});

describe('§11.6, §11.7 — a policy\'s time of attestation is when the Registry stores it', () => {
  it('the Registry refuses to store a policy whose signer is revoked at that time', async () => {
    const t0 = new Date();
    const registry = await Registry.create({ now: t0 });
    const t = template();
    await registry.issue(await registry.attest(t), { now: t0 });
    registry.revokeSigner('owner', { revoked_at: iso(t0.getTime() - MIN), reason: 'affiliationChanged' });
    await expect(registry.adoptPolicyFor(t, { now: t0 })).rejects.toMatchObject({ code: 'ERR_SIGNER_REVOKED' });
  });
});

describe('the walk validates policy and grant signers as of its own clock', () => {
  let base, now;
  beforeAll(async () => { now = new Date(); base = await buildDefaultDocument({ now }); }, 30_000);
  const clone = () => JSON.parse(JSON.stringify(base));
  const run = (d) => runPipeline({ document: d, now });
  const serialOf = (d, role) => serialHex(parseCertificate(d.authorities[role].cert_pem));

  it('a policy whose Owner certificate is on the signer list is refused, whatever the reason, citing §9.4', async () => {
    const d = clone();
    d.crl.signers = [{ serial: serialOf(d, 'owner'), revoked_at: iso(now.getTime() - MIN), reason: 'superseded' }];
    const r = await run(d);
    expect([r.error_code, r.draft_section]).toEqual(['ERR_SIGNER_REVOKED', '9.4']);
  });
  it('a grant whose Policy Authority certificate is on the signer list is refused', async () => {
    const d = clone();
    await spawnAcrossOrganizations(d, {}, { now });
    d.crl.signers = [{ serial: serialOf(d, 'pa'), revoked_at: iso(now.getTime() - MIN), reason: 'keyCompromise' }];
    expect((await run(d)).error_code).toBe('ERR_SIGNER_REVOKED');
  });
  it('an entry naming another certificate changes nothing', async () => {
    const d = clone();
    d.crl.signers = [{ serial: '00ff', revoked_at: iso(now.getTime() - MIN), reason: 'keyCompromise' }];
    expect((await run(d)).verdict).toBe('PASS');
  });
  it('an unreadable signer list is refused, not read as empty (fail closed)', async () => {
    for (const signers of ['x', [{ serial: serialOf(base, 'owner') }], [{ serial: 'zz', revoked_at: iso(now), reason: 'superseded' }],
      [{ serial: '00ff', revoked_at: iso(now), reason: 'compromised' }]]) {
      const d = clone(); d.crl.signers = signers;
      expect((await run(d)).error_code).toBe('ERR_SIGNER_REVOKED');
    }
  });
});

describe('the signer list format', () => {
  it('names the RFC 5280 §5.3.1 reasons, and nothing else', () => {
    expect(SIGNER_REVOCATION_REASONS).toContain('keyCompromise');
    expect(SIGNER_REVOCATION_REASONS).toContain('superseded');
    expect(() => validateSignerList([{ serial: '0a', revoked_at: '2026-11-24T00:00:00Z', reason: 'keyCompromise',
      invalidity_date: '2026-11-23T00:00:00Z' }])).not.toThrow();
    for (const bad of [{ serial: '0a', revoked_at: '2026-11-24T00:00:00Z', reason: 'keyCompromise', extra: 'x' },
      { serial: '0A', revoked_at: '2026-11-24T00:00:00Z', reason: 'superseded' },
      { serial: '0a', revoked_at: 'yesterday', reason: 'superseded' }]) {
      expect(() => validateSignerList([bad])).toThrow(DenyError);
    }
  });
});
