/**
 * Row 23 — §10.1 Check 2, at the Registry:
 *
 *   "The requested child template MUST be currently registered, CA-signed,
 *   not self-signed, not present in the current CRL, not DISABLED under
 *   Section 12.4, and owned either by the spawning agent's organization or by
 *   an organization that has issued a grant ..."
 *
 * §10.2 step 2: "Registry check -- child template registered, CA-signed, not
 * revoked, not DISABLED ... NO --> DENY, audit log".
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry, newAgentId } from '../src/mint.js';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { childOf, reissueThroughRegistry } from '../src/scenarios.js';

async function registryWithParent(now, childId) {
  const registry = await Registry.create({ now });
  const parent = templateFor({ subject: newAgentId(), scopes: ['read:events'], canSpawn: [childId], maxChildren: 1,
    permittedOperations: ['spawn'], ttlSeconds: 86400 });
  await registry.issue(await registry.attest(parent), { now });
  await registry.adoptPolicyFor(parent, { now });
  return { registry, parent };
}

describe('§10.1 Check 2 — the Registry refuses to spawn a DISABLED or revoked child template', () => {
  let now;
  beforeAll(() => { now = new Date(); });

  it('a DISABLED child template is refused, and the refusal is audited', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent(now, childId);
    const attested = await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] }));
    await registry.disableTemplate(childId, { now });
    const e = await registry.spawn({ attested, parent, now }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_AGENT_DISABLED' });
    expect(e.detail).toMatch(/§10\.1 Check 2/);
    expect(registry.audit.chain.at(-1)).toMatchObject({ outcome: 'DENIED', child_template_id: childId });
  });
  it('a revoked child template is refused', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent(now, childId);
    const attested = await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] }));
    registry.revokedSubjects.add(childId);
    const e = await registry.spawn({ attested, parent, now }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_AGENT_REVOKED' });
    expect(e.detail).toMatch(/§10\.1 Check 2/);
  });
  it('an ACTIVE child template still spawns', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent(now, childId);
    const issued = await registry.spawn({ attested: await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] })), parent, now });
    expect(issued.agent_id).toBe(childId);
  });
});

describe('§10.1 Check 2 — a Registry rebuilt from the document reads the document\'s CRL and DISABLED list', () => {
  let base, now;
  beforeAll(async () => { now = new Date(); base = await buildDefaultDocument({ now }); }, 30_000);

  it('re-spawning a child the document lists as DISABLED is refused', async () => {
    const d = structuredClone(base);
    d.crl.disabled = [childOf(d).metadata.agent_id];
    await expect(reissueThroughRegistry(d, childOf(d), {}, { now })).rejects.toMatchObject({ code: 'ERR_AGENT_DISABLED' });
  });
  it('re-spawning a child the document lists as revoked is refused', async () => {
    const d = structuredClone(base);
    d.crl.revoked = [childOf(d).metadata.agent_id];
    await expect(reissueThroughRegistry(d, childOf(d), {}, { now })).rejects.toMatchObject({ code: 'ERR_AGENT_REVOKED' });
  });
  it('an unreadable DISABLED or revoked list is refused, not read as empty (§15.1)', async () => {
    for (const crl of [{ revoked: 'x', disabled: [] }, { revoked: [], disabled: 'x' }, { revoked: [1], disabled: [] }]) {
      const d = structuredClone(base);
      d.crl = crl;
      await expect(Registry.fromDocument(d, { now })).rejects.toMatchObject({ code: 'ERR_AGENT_REVOKED' });
    }
  });
});

describe('§15.1, §14.1 — a revoked spawning agent cannot spawn', () => {
  let now;
  beforeAll(() => { now = new Date(); });
  it('the Registry refuses a spawn from a parent revoked as an identity', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent(now, childId);
    registry.revokedSubjects.add(parent.subject);
    const e = await registry.spawn({ attested: await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] })), parent, now }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_AGENT_REVOKED' });
    expect(e.detail).toMatch(/spawning agent/);
  });
  it('the Registry refuses a spawn from a parent whose certificate it revoked', async () => {
    const childId = newAgentId();
    const { registry, parent } = await registryWithParent(now, childId);
    await registry.revokeCertificate({ serial: registry.issued.get(parent.subject).serial, subject: parent.subject, reason: 'keyCompromise', now });
    await expect(registry.spawn({ attested: await registry.attest(templateFor({ subject: childId, scopes: ['read:events'] })), parent, now }))
      .rejects.toMatchObject({ code: 'ERR_AGENT_REVOKED' });
  });
});

describe('§8.1 — the conformance gate refuses a template permitted to spawn specific children and not to spawn', () => {
  it('CanSpawn names a child while PermittedOperations omits spawn: the gate SHOULD refuse it, and does', async () => {
    const registry = await Registry.create();
    const t = templateFor({ subject: newAgentId(), scopes: ['read:events'], canSpawn: [newAgentId()], maxChildren: 1, permittedOperations: ['read'] });
    const e = await registry.attest(t).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_TEMPLATE_NONCONFORMING' });
    expect(e.detail).toMatch(/PermittedOperations/);
  });
  it('an empty CanSpawn without spawn, and a CanSpawn with spawn, both pass the gate', async () => {
    const registry = await Registry.create();
    await registry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'], permittedOperations: ['read'] }));
    await registry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'], canSpawn: [newAgentId()], maxChildren: 1, permittedOperations: ['spawn'] }));
  });
});
