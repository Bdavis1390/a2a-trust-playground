/**
 * Row 10 — §12.4, Template Lifecycle:
 *
 *   DELETED: "Certificate revoked, CRL updated, registry entry removed.
 *   Irreversible. Audit log preserved."
 *
 *   "A DELETED template's Subject and the public key of its last certificate
 *   MUST NOT be reused: the Registry MUST refuse a new template with that
 *   Subject and a CSR for that key."
 *
 *   "Disable SHOULD precede delete. Implementations SHOULD enforce a mandatory
 *   waiting period between DISABLED and DELETED."
 *
 * The waiting period here: deletion is refused until every certificate issued
 * under the template before it was DISABLED has expired ("Existing agents run
 * to TTL expiry"), so at most ttl_seconds after DISABLED, and at once when
 * none is unexpired.
 */
import { describe, it, expect } from 'vitest';
import { Registry, newAgentId, generateKeyPair } from '../src/mint.js';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { parseCertificate, serialHex } from '../src/x509.js';
import { childOf, parentOf, publishRegistryState } from '../src/scenarios.js';

const HOUR = 3600_000;
const template = (subject = newAgentId()) => templateFor({ subject, scopes: ['read:events'], ttlSeconds: 3600 });
const serialOf = (pem) => serialHex(parseCertificate(pem));

async function issuedAgent(now) {
  const registry = await Registry.create({ now });
  const keys = await generateKeyPair();
  const t = template();
  const agent = await registry.issue(await registry.attest(t), { now, subjectKeys: keys });
  return { registry, t, keys, agent };
}

describe('§12.4 — DISABLED, then DELETED once existing agents have run to TTL expiry', () => {
  it('deletion is refused unless the template is DISABLED first', async () => {
    const now = new Date();
    const { registry, t } = await issuedAgent(now);
    const e = await registry.deleteTemplate(t.subject, { now: new Date(now.getTime() + 2 * HOUR) }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_DELETE_REFUSED' });
    expect(e.detail).toMatch(/DISABLED/);
  });
  it('deletion is refused while a certificate issued before DISABLED is unexpired, and allowed once it expires', async () => {
    const now = new Date();
    const { registry, t } = await issuedAgent(now);
    await registry.disableTemplate(t.subject, { now });
    const e = await registry.deleteTemplate(t.subject, { now: new Date(now.getTime() + 30 * 60_000) }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_DELETE_REFUSED' });
    expect(e.detail).toMatch(/TTL expiry/);
    await registry.deleteTemplate(t.subject, { now: new Date(now.getTime() + 2 * HOUR) });
    expect(registry.isDeleted(t.subject)).toBe(true);
  });
  it('a DISABLED template with no unexpired certificate is deleted at once', async () => {
    const now = new Date();
    const registry = await Registry.create({ now });
    const t = template();
    await registry.attest(t);
    await registry.disableTemplate(t.subject, { now });
    await registry.deleteTemplate(t.subject, { now });
    expect(registry.isDeleted(t.subject)).toBe(true);
  });
  it('DELETED: certificate revoked, CRL updated, registry entry removed, audit log preserved', async () => {
    const now = new Date();
    const { registry, t, agent } = await issuedAgent(now);
    const later = new Date(now.getTime() + 2 * HOUR);
    const auditBefore = registry.audit.length;
    await registry.disableTemplate(t.subject, { now });
    await registry.deleteTemplate(t.subject, { now: later });
    expect(registry.certificateRevocations).toContainEqual(
      { serial: serialOf(agent.cert_pem), revoked_at: later.toISOString(), reason: 'cessationOfOperation' });
    expect(registry.issued.has(t.subject)).toBe(false);
    expect(registry.audit.length).toBeGreaterThan(auditBefore);
    expect(registry.audit.chain.at(-1)).toMatchObject({ action: 'delete_template', agent: t.subject });
    expect(registry.deletions).toEqual([expect.objectContaining({ subject: t.subject, deleted_at: later.toISOString() })]);
  });
});

describe('§12.4 — a DELETED template\'s Subject and last key are never reused', () => {
  async function deleted() {
    const now = new Date();
    const fixture = await issuedAgent(now);
    const later = new Date(now.getTime() + 2 * HOUR);
    await fixture.registry.disableTemplate(fixture.t.subject, { now });
    await fixture.registry.deleteTemplate(fixture.t.subject, { now: later });
    return { ...fixture, later };
  }
  it('a new template with that Subject is refused, at attestation and at issuance', async () => {
    const { registry, t, later } = await deleted();
    await expect(registry.attest(template(t.subject))).rejects.toMatchObject({ code: 'ERR_DELETED_REUSE' });
    const other = await Registry.create({ now: later });
    const attested = await other.attest(template(t.subject));
    other.deletions = registry.deletions;
    await expect(other.issue(attested, { now: later })).rejects.toMatchObject({ code: 'ERR_DELETED_REUSE' });
  });
  it('a certificate for that key is refused, for any Subject', async () => {
    const { registry, keys, later } = await deleted();
    const e = await registry.issue(await registry.attest(template()), { now: later, subjectKeys: keys }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_DELETED_REUSE' });
    expect(e.detail).toMatch(/key/);
  });
  it('the deletion is carried in the document, so a Registry rebuilt from it still refuses reuse', async () => {
    const now = new Date();
    const d = await buildDefaultDocument({ now });
    const registry = await Registry.fromDocument(d, { now });
    const child = childOf(d).metadata.agent_id;
    await registry.disableTemplate(child, { now });
    const later = new Date(now.getTime() + 13 * HOUR);
    await registry.deleteTemplate(child, { now: later });
    publishRegistryState(d, registry);
    expect(d.crl.deleted).toEqual([expect.objectContaining({ subject: child })]);
    const rebuilt = await Registry.fromDocument(d, { now: later });
    await expect(rebuilt.attest(template(child))).rejects.toMatchObject({ code: 'ERR_DELETED_REUSE' });
  }, 30_000);
  it('an unreadable deletion record is refused, not read as empty', async () => {
    const d = await buildDefaultDocument();
    for (const deletedList of ['x', [{ subject: 'nope' }], [{ subject: newAgentId(), key_sha256: 'zz', deleted_at: new Date().toISOString() }]]) {
      d.crl.deleted = deletedList;
      await expect(Registry.fromDocument(d)).rejects.toMatchObject({ code: 'ERR_DELETED_REUSE' });
    }
  }, 30_000);
  it('the walk refuses the DELETED template\'s certificate: it was revoked', async () => {
    const now = new Date();
    const d = await buildDefaultDocument({ now });
    const registry = await Registry.fromDocument(d, { now });
    const parent = parentOf(d).metadata.agent_id;
    await registry.disableTemplate(parent, { now });
    await registry.deleteTemplate(parent, { now: new Date(now.getTime() + 25 * HOUR) });
    publishRegistryState(d, registry);
    const r = await runPipeline({ document: d, now });
    expect(r.error_code).toBe('ERR_AGENT_REVOKED');
  }, 30_000);
});
