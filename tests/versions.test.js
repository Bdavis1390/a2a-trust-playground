/**
 * Row 7 — §12.1: "The Registry MUST revoke the prior certificate when it
 * issues the new one, and MUST publish that revocation where Section 14.4
 * says relying parties find it, so that one identity never has two valid
 * certificates."
 *
 * One certificate is revoked by its serial, in crl.certificates; an agent ID
 * in crl.revoked still revokes every certificate of that identity.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry, newAgentId } from '../src/mint.js';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { parseCertificate, serialHex } from '../src/x509.js';
import { childOf, parentOf, reissueThroughRegistry, setInForcePolicy } from '../src/scenarios.js';

const serialOf = (pem) => serialHex(parseCertificate(pem));

describe('§12.1 — the Registry revokes the prior certificate when it issues the new one', () => {
  it('a new version (new terms, same Subject) revokes the prior certificate by serial, and audits it', async () => {
    const now = new Date();
    const registry = await Registry.create({ now });
    const t = templateFor({ subject: newAgentId(), scopes: ['read:events', 'write:events'] });
    const v1 = await registry.issue(await registry.attest(t), { now });
    const v2 = await registry.issue(await registry.attest({ ...t, allowed_scopes: ['read:events'] }), { now });
    expect(registry.certificateRevocations).toEqual([
      { serial: serialOf(v1.cert_pem), revoked_at: now.toISOString(), reason: 'superseded' },
    ]);
    expect(serialOf(v2.cert_pem)).not.toBe(serialOf(v1.cert_pem));
    expect(registry.audit.chain.at(-2)).toMatchObject({ action: 'revoke_certificate', agent: t.subject });
  });
  it('a renewal from the same attestation also leaves one valid certificate', async () => {
    const now = new Date();
    const registry = await Registry.create({ now });
    const attested = await registry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'] }));
    const first = await registry.issue(attested, { now });
    await registry.issue(attested, { now: new Date(now.getTime() + 60_000) });
    expect(registry.certificateRevocations.map((e) => e.serial)).toEqual([serialOf(first.cert_pem)]);
  });
  it('the first certificate for a Subject revokes nothing', async () => {
    const registry = await Registry.create();
    await registry.issue(await registry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'] })));
    expect(registry.certificateRevocations).toEqual([]);
  });
});

describe('§12.1, §14.4 — published where relying parties look, and honoured by the walk', () => {
  let base, now;
  beforeAll(async () => { now = new Date(); base = await buildDefaultDocument({ now }); }, 30_000);
  const clone = () => JSON.parse(JSON.stringify(base));
  const run = (d, at = new Date()) => runPipeline({ document: d, now: at });

  it('re-issuing through the Registry publishes the prior certificate in crl.certificates; the new one passes', async () => {
    const d = clone();
    const prior = parentOf(d).cert_pem;
    await reissueThroughRegistry(d, parentOf(d), {}, { now });
    expect(d.crl.certificates.map((e) => e.serial)).toEqual([serialOf(prior)]);
    // §12.3: the new version inherits no policy; the walk passes once one is adopted.
    expect(d.policies.some((p) => p.body.subject === parentOf(d).metadata.agent_id)).toBe(false);
    await setInForcePolicy(d, parentOf(d).metadata.agent_id);
    expect((await run(d)).verdict).toBe('PASS');
  });
  it('the prior certificate, presented again, is refused as revoked', async () => {
    const d = clone();
    const prior = { ...childOf(d) };
    await reissueThroughRegistry(d, childOf(d), {}, { now });
    Object.assign(childOf(d), { cert_pem: prior.cert_pem });
    const r = await run(d);
    expect([r.error_code, r.draft_section]).toEqual(['ERR_AGENT_REVOKED', '14']);
    expect(r.stages.find((s) => s.result === 'DENY').detail).toMatch(/serial/);
  });
  it('a listed serial is refused; an unrelated one changes nothing', async () => {
    let d = clone();
    d.crl.certificates = [{ serial: serialOf(childOf(d).cert_pem), revoked_at: now.toISOString(), reason: 'keyCompromise' }];
    expect((await run(d)).error_code).toBe('ERR_AGENT_REVOKED');
    d = clone();
    d.crl.certificates = [{ serial: '00ff', revoked_at: now.toISOString(), reason: 'superseded' }];
    expect((await run(d)).verdict).toBe('PASS');
  });
  it('an unreadable certificate revocation list is refused, not read as empty (§14.4, §15.1)', async () => {
    for (const certificates of ['x', [{ serial: '00ff' }], [{ serial: 'ZZ', revoked_at: now.toISOString(), reason: 'superseded' }],
      [{ serial: '00ff', revoked_at: now.toISOString(), reason: 'superseded', invalidity_date: now.toISOString() }]]) {
      const d = clone(); d.crl.certificates = certificates;
      expect((await run(d)).error_code).toBe('ERR_AGENT_REVOKED');
    }
  });
  it('an agent ID in crl.revoked still revokes every certificate of that identity', async () => {
    const d = clone(); d.crl.revoked = [childOf(d).metadata.agent_id];
    expect((await run(d)).error_code).toBe('ERR_AGENT_REVOKED');
  });
});

describe('§12.3 — a new version inherits no dynamic policy', () => {
  it('the Registry retires the policy in force when a fresh attestation issues, and audits it', async () => {
    const now = new Date();
    const registry = await Registry.create({ now });
    const t = templateFor({ subject: newAgentId(), scopes: ['read:events'] });
    await registry.issue(await registry.attest(t), { now });
    await registry.adoptPolicyFor(t, { now });
    expect(registry.policies.has(t.subject)).toBe(true);
    await registry.issue(await registry.attest(t), { now });
    expect(registry.policies.has(t.subject)).toBe(false);
    expect(registry.audit.chain.some((e) => e.action === 'retire_policy' && e.agent === t.subject)).toBe(true);
  });
  it('a renewal from the same attestation keeps its policy', async () => {
    const now = new Date();
    const registry = await Registry.create({ now });
    const t = templateFor({ subject: newAgentId(), scopes: ['read:events'] });
    const attested = await registry.attest(t);
    await registry.issue(attested, { now });
    await registry.adoptPolicyFor(t, { now });
    await registry.issue(attested, { now: new Date(now.getTime() + 60_000) });
    expect(registry.policies.has(t.subject)).toBe(true);
  });
});
