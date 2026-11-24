/**
 * Row 6 — §12.1, not grandfathered:
 *
 *   "When the rules a Registry or a relying party verifies against change, so
 *   that an existing attestation no longer passes them, that attestation is
 *   not grandfathered: certificates issued under it MUST be refused under the
 *   new rules, as any non-conforming template would be. The only way forward
 *   is a fresh attestation of the same terms, which is a new version under
 *   this section and receives a new certificate as above."
 *
 * The rule change shown is RSASSA-PSS turned off, which §3.1 allows: a relying
 * party "MAY support the RSASSA-PSS and ECDSA P-384 rows" and "MUST refuse a
 * signature whose signer key falls in a row it does not support".
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry, newAgentId } from '../src/mint.js';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { parseCertificate, serialHex } from '../src/x509.js';
import { SIGNATURE_ROWS } from '../src/crypto-sign.js';
import { childOf, parentOf, setInForcePolicy } from '../src/scenarios.js';

const NO_RSA = SIGNATURE_ROWS.filter((r) => r !== 'RSA');
const serialOf = (pem) => serialHex(parseCertificate(pem));
const template = () => templateFor({ subject: newAgentId(), scopes: ['read:events'] });

describe('§3.1 — the rows a relying party supports', () => {
  it('all four by default; P-256 and Ed25519 are the two it MUST support', () => {
    expect([...SIGNATURE_ROWS].sort()).toEqual(['Ed25519', 'P-256', 'P-384', 'RSA']);
  });
  it('a Registry refuses to support fewer than the two MUST rows', async () => {
    const registry = await Registry.create();
    await expect(registry.applyRules({ rows: ['RSA', 'P-384'] })).rejects.toMatchObject({ code: 'ERR_SIGNATURE_ALGORITHM' });
  });
});

describe('§12.1 — the Registry applies its new rules', () => {
  let now;
  beforeAll(() => { now = new Date(); });

  it('turning RSA off revokes every live certificate issued under an RSA attestation, and audits it', async () => {
    const registry = await Registry.create({ now, signerKeyType: 'RSA' });
    const agent = await registry.issue(await registry.attest(template()), { now });
    const revoked = await registry.applyRules({ rows: NO_RSA, now });
    expect(revoked).toEqual([serialOf(agent.cert_pem)]);
    expect(registry.certificateRevocations).toContainEqual(
      { serial: serialOf(agent.cert_pem), revoked_at: now.toISOString(), reason: 'privilegeWithdrawn' });
    expect(registry.audit.chain.at(-1)).toMatchObject({ action: 'revoke_certificate' });
  });
  it('a renewal from that attestation is refused: it is not grandfathered', async () => {
    const registry = await Registry.create({ now, signerKeyType: 'RSA' });
    const attested = await registry.attest(template());
    await registry.issue(attested, { now });
    await registry.applyRules({ rows: NO_RSA, now });
    const e = await registry.issue(attested, { now }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_NOT_GRANDFATHERED' });
    expect(e.detail).toMatch(/RSA/);
  });
  it('a first attestation under the new rules is refused as an unsupported row (§3.1)', async () => {
    const registry = await Registry.create({ now, signerKeyType: 'RSA' });
    await registry.applyRules({ rows: NO_RSA, now });
    await expect(registry.issue(await registry.attest(template()), { now }))
      .rejects.toMatchObject({ code: 'ERR_SIGNATURE_ALGORITHM' });
  });
  it('the way forward: P-256 signers, a fresh attestation of the same terms, a new version', async () => {
    const registry = await Registry.create({ now, signerKeyType: 'RSA' });
    const t = template();
    const v1 = await registry.issue(await registry.attest(t), { now });
    await registry.applyRules({ rows: NO_RSA, now });
    await registry.rekeySigners({ keyType: 'P-256', now });
    const v2 = await registry.issue(await registry.attest(t), { now });
    expect(parseCertificate(v2.cert_pem).subject).toBeTruthy();
    expect(registry.certificateRevocations.map((e) => e.serial)).toEqual([serialOf(v1.cert_pem)]);
  });
  it('a certificate attested by P-256 signers is untouched', async () => {
    const registry = await Registry.create({ now });
    await registry.issue(await registry.attest(template()), { now });
    expect(await registry.applyRules({ rows: NO_RSA, now })).toEqual([]);
  });
});

describe('§12.1, §3.1 — the walk, under its own rules', () => {
  let rsaDoc, p256Doc, now;
  beforeAll(async () => {
    now = new Date();
    rsaDoc = await buildDefaultDocument({ now, signerKeyType: 'RSA', withAttestations: true });
    p256Doc = await buildDefaultDocument({ now, withAttestations: true });
  }, 60_000);
  const clone = (d) => JSON.parse(JSON.stringify(d));
  const run = (d, signatureRows) => runPipeline({ document: d, now, ...(signatureRows ? { signatureRows } : {}) });

  it('documents carrying attestation envelopes pass while every row is supported', async () => {
    expect((await run(clone(rsaDoc))).verdict).toBe('PASS');
    expect((await run(clone(p256Doc))).verdict).toBe('PASS');
  });
  it('with RSA turned off, an agent whose carried attestation was signed with RSA keys is refused, citing §12.1', async () => {
    const d = clone(rsaDoc); delete d.policy; d.policies = [];
    const r = await run(d, NO_RSA);
    expect([r.error_code, r.draft_section]).toEqual(['ERR_NOT_GRANDFATHERED', '12.1']);
  });
  it('with RSA turned off, a policy signed with RSA keys is refused (§3.1)', async () => {
    const d = clone(rsaDoc);
    for (const n of d.chain) delete n.attestation;
    const r = await run(d, NO_RSA);
    expect([r.error_code, r.draft_section]).toEqual(['ERR_SIGNATURE_ALGORITHM', '3.1']);
  });
  it('a P-256-attested document passes with RSA turned off', async () =>
    expect((await run(clone(p256Doc), NO_RSA)).verdict).toBe('PASS'));
  it('an attestation that is not of this certificate\'s template is refused', async () => {
    const d = clone(p256Doc);
    childOf(d).attestation = parentOf(d).attestation;
    const r = await run(d);
    expect(r.error_code).toBe('ERR_TEMPLATE_SIGNATURE');
  });
  it('an attestation whose signatures do not verify under the document\'s signer certificates is refused', async () => {
    const d = clone(p256Doc);
    childOf(d).attestation.owner_sig = parentOf(d).attestation.owner_sig;
    expect((await run(d)).error_code).toBe('ERR_TEMPLATE_SIGNATURE');
  });
  it('an attestation envelope with a member it may not carry is refused', async () => {
    const d = clone(p256Doc);
    childOf(d).attestation.content_hash = '00';
    expect((await run(d)).error_code).toBe('ERR_ENVELOPE_MEMBER');
  });
  it('a relying party supporting fewer than the two MUST rows refuses to run', async () => {
    expect((await run(clone(p256Doc), ['RSA'])).error_code).toBe('ERR_SIGNATURE_ALGORITHM');
  });
  it('the setting changes nothing about a policy re-signed with P-256 keys', async () => {
    const d = clone(p256Doc);
    await setInForcePolicy(d, childOf(d).metadata.agent_id, { scopes: ['read:events'] });
    expect((await run(d, NO_RSA)).verdict).toBe('PASS');
  });
});
