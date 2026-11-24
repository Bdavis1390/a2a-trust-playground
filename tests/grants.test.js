/**
 * §13.4 — Unilateral Revocation, at the Grantor's Registry:
 *
 *   "On revoking a grant the Registry MUST revoke, under Section 14, every
 *   unexpired certificate whose grant_id names it, and MUST refuse further
 *   spawn requests under it. A relying party in either organization then
 *   learns of the revocation through the revocation state the certificate
 *   itself points to (Section 14.4)".
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry } from '../src/mint.js';
import { buildDefaultDocument } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { parseCertificate, serialHex } from '../src/x509.js';
import { childOf, spawnAcrossOrganizations, reissueThroughRegistry, publishRegistryState } from '../src/scenarios.js';

describe('§13.4 — revoking a grant', () => {
  let crossOrg, now;
  beforeAll(async () => {
    now = new Date();
    crossOrg = await buildDefaultDocument({ now });
    await spawnAcrossOrganizations(crossOrg, {}, { now });
  }, 30_000);

  it('revokes every unexpired certificate issued under the grant, by serial, and audits it', async () => {
    const d = structuredClone(crossOrg);
    const registry = await Registry.fromDocument(d, { now });
    const revoked = await registry.revokeGrant(d.grant.body.grant_id, { now });
    expect(revoked).toEqual([serialHex(parseCertificate(childOf(d).cert_pem))]);
    expect(registry.certificateRevocations).toContainEqual(expect.objectContaining({ serial: revoked[0], reason: 'privilegeWithdrawn' }));
    expect(registry.audit.chain.at(-1)).toMatchObject({ action: 'revoke_grant' });
  });
  it('a relying party learns of it through the certificate\'s revocation state', async () => {
    const d = structuredClone(crossOrg);
    const registry = await Registry.fromDocument(d, { now });
    await registry.revokeGrant(d.grant.body.grant_id, { now });
    publishRegistryState(d, registry);
    expect(d.crl.grants).toEqual([d.grant.body.grant_id]);
    const r = await runPipeline({ document: d, now });
    expect(r.error_code).toBe('ERR_AGENT_REVOKED');
  });
  it('the Registry refuses further spawn requests under it, even rebuilt from the document', async () => {
    const d = structuredClone(crossOrg);
    const registry = await Registry.fromDocument(d, { now });
    await registry.revokeGrant(d.grant.body.grant_id, { now });
    publishRegistryState(d, registry);
    const e = await reissueThroughRegistry(d, childOf(d), {}, { now, grant: d.grant }).catch((x) => x);
    expect(e).toMatchObject({ code: 'ERR_GRANT_REVOKED' });
    expect(e.section).toBe('13.4');
  });
  it('a grant not revoked still spawns', async () => {
    const d = structuredClone(crossOrg);
    await reissueThroughRegistry(d, childOf(d), {}, { now, grant: d.grant });
    expect((await runPipeline({ document: d, now })).verdict).toBe('PASS');
  });
  it('an unreadable revoked-grant list is refused, not read as empty', async () => {
    for (const grants of ['x', ['not-a-uuid'], [7]]) {
      const d = structuredClone(crossOrg);
      d.crl.grants = grants;
      await expect(Registry.fromDocument(d, { now })).rejects.toMatchObject({ code: 'ERR_GRANT_REVOKED' });
    }
  });
});
