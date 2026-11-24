/**
 * Document manipulations shared by the page's buttons and the test suite.
 *
 * Every function here is a pure "document in, document changed" operation
 * over the JSON the editor holds. The buttons in app.js call these and then
 * validate; the unit and e2e tests call the same functions, so what is tested
 * is what the visitor presses.
 *
 * Two layers of issuance are deliberately visible here:
 *
 *   reissueThroughRegistry   the Registry's gates (§9.1, §9.2, §9.4, the six
 *                            steps of §10.2, §19.2) — what a correct CA does
 *   issueRaw                 the CA key with no gate — what a compromised or
 *                            careless CA does, and what the relying party's
 *                            checks exist to catch
 */

import { Registry, issueCertificate, generateAgentKeyPair, newAgentId, toPem } from './mint.js';
import { holdAgentKey } from './keystore.js';
import { signEnvelope, privateKeyFromPem } from './crypto-sign.js';
import { parseCertificate, parseTemplateExtension, parseSpawnExtension } from './x509.js';

export const agentsOf = (d) => (d.chain ?? []).filter((n) => n.role === 'agent');
export const childOf = (d) => agentsOf(d).find((n) => n.metadata?.parent_agent_id) ?? agentsOf(d)[1];
export const parentOf = (d) => agentsOf(d).find((n) => !n.metadata?.parent_agent_id) ?? agentsOf(d)[0];

/** The template inside a node's certificate — where authority actually lives. */
export const templateOf = (node) => parseTemplateExtension(parseCertificate(node.cert_pem));
export const spawnOf = (node) => parseSpawnExtension(parseCertificate(node.cert_pem));

/** The policy the document says is in force for a subject (§11.4), or null. */
export const inForceOf = (d, subject) => (d.policies ?? []).find((p) => p?.body?.subject === subject) ?? null;

async function authorityKeys(d) {
  return {
    ownerKey: await privateKeyFromPem(d.authorities.owner.key_pem),
    paKey: await privateKeyFromPem(d.authorities.pa.key_pem),
  };
}

/**
 * Re-state the policy in force for a subject with some members changed, signed
 * by both authorities. The Registry's store and the document's `policies` are
 * the same thing seen from two sides, so the page edits it here.
 */
export async function setInForcePolicy(d, subject, changes = {}) {
  const { ownerKey, paKey } = await authorityKeys(d);
  const current = inForceOf(d, subject);
  // With none in force (a new version inherits none, §12.3), a fresh policy
  // starts from the template certificate's own ceiling, version 1.
  const node = (d.chain ?? []).find((n) => n.role === 'agent' && n.metadata?.agent_id === subject);
  const t = !current && node ? templateOf(node) : null;
  const fresh = t ? { owner: t.owner, org_id: t.org_id, scopes: [...t.allowed_scopes], spawn_targets: [...t.can_spawn],
    version: 1, issued_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') } : {};
  const body = { ...(current?.body ?? fresh), ...changes, subject };
  const envelope = await signEnvelope(body, ownerKey, paKey, { withHash: true });
  d.policies = (d.policies ?? []).filter((p) => p?.body?.subject !== subject);
  d.policies.push(envelope);
  return envelope;
}

/** Remove the policy in force for a subject — what a store does when a template version is retired (§12.3). */
export function dropInForcePolicy(d, subject) {
  d.policies = (d.policies ?? []).filter((p) => p?.body?.subject !== subject);
}

/**
 * Re-issue an agent through the Registry the document carries, with a changed
 * template. Fresh keys, same identity — identity is the UUID, not the key. A
 * child is re-spawned, so it gets a fresh spawn nonce and timestamp, and a
 * cross-organizational child is re-spawned under the grant it is handed.
 */
export async function reissueThroughRegistry(d, node, changes = {}, { now = new Date(), grant = null } = {}) {
  const registry = await Registry.fromDocument(d, { now });
  const template = { ...templateOf(node), ...changes };
  const attested = await registry.attest(template);
  const parentId = node.metadata?.parent_agent_id ?? null;
  const issued = parentId
    ? await registry.spawn({ attested, parent: templateOf(parentOf(d)), now, grant })
    : await registry.issue(attested, { now });
  node.cert_pem = issued.cert_pem;
  delete node.key_pem;                 // §9.4: the key stays with the agent (held by the page)
  publishRegistryState(d, registry);
  return issued;
}

/**
 * Write the Registry's revocation and lifecycle state into the document: the
 * certificates it revoked (§12.1, §14.4: published where relying parties
 * look), the templates it holds DISABLED, and the record of DELETED ones
 * (§12.4), which the page carries so a Registry rebuilt from the document
 * still refuses their reuse.
 */
export function publishRegistryState(d, registry) {
  // §12.3 — a policy the Registry retired (a new version inherits none) is no
  // longer in force.
  d.policies = (d.policies ?? []).filter((p) => registry.policies.has(p?.body?.subject));
  d.crl = {
    ...(d.crl ?? {}),
    certificates: structuredClone(registry.certificateRevocations),
    disabled: [...registry.disabled],
    revoked: [...new Set([...(d.crl?.revoked ?? []), ...registry.revokedSubjects])],
    ...(registry.deletions.length ? { deleted: structuredClone(registry.deletions) } : {}),
    ...(registry.revokedGrants.size ? { grants: [...registry.revokedGrants] } : {}),
  };
}

/**
 * Issue with the CA key directly, bypassing every gate.
 *
 * @param {object} d      the document
 * @param {object} node   the chain node to re-issue
 * @param {object} [opts]
 * @param {object} [opts.template]   member overrides for the Agent Template extension
 * @param {object|null} [opts.spawn] Agent Spawn members; `undefined` keeps the node's own, `null` removes it
 * @param {Date}   [opts.notBefore]
 * @param {Date}   [opts.notAfter]
 * @param {number[]} [opts.keyUsageBits]
 * @param {number} [opts.serialBytes]
 * @param {Uint8Array} [opts.serialOctets]
 * @param {boolean} [opts.revocationSource]
 * @param {boolean} [opts.criticalExtensions]
 */
export async function issueRaw(d, node, { template = {}, spawn = undefined, ...opts } = {}) {
  const registry = await Registry.fromDocument(d);
  const merged = { ...templateOf(node), ...template };
  const keys = await generateAgentKeyPair();
  const now = opts.notBefore ?? new Date();
  const cert = await issueCertificate({
    commonName: merged.subject, subjectPublicKey: keys.publicKey, issuer: registry.issuer,
    notBefore: now, notAfter: opts.notAfter ?? new Date(now.getTime() + merged.ttl_seconds * 1000),
    template: merged,
    spawn: spawn === undefined ? spawnOf(node) : spawn,
    keyUsageBits: opts.keyUsageBits ?? null, serialBytes: opts.serialBytes ?? 19,
    serialOctets: opts.serialOctets ?? null,
    revocationSource: opts.revocationSource ?? true,
    criticalExtensions: opts.criticalExtensions ?? true,
    uris: opts.uris,
  });
  node.cert_pem = await toPem(cert);
  delete node.key_pem;
  holdAgentKey(node.cert_pem, keys.privateKey);
  return cert;
}

/** Re-sign the policy envelope after editing its body, with both authority keys. */
export async function resignPolicy(d) {
  const { ownerKey, paKey } = await authorityKeys(d);
  d.policy = await signEnvelope(d.policy.body, ownerKey, paKey, { withHash: true });
}

/**
 * Move the child to a partner organization and issue the grant that permits
 * the spawn (§13). The grant is issued FIRST, because the Registry requires it
 * at spawn time (§10.2 step 2) and records its grant_id in the child's
 * certificate (§10.5); `grantChanges` are then applied to the grant AFTER
 * issuance and validly re-signed, so what the relying party sees is a grant
 * that was tampered with — or expired, or narrowed — since the spawn.
 *
 * The same Owner and Policy Authority sign for both organizations here, which
 * is the "federated CA" option of §13.3: both trust one root, and this page
 * holds every key.
 */
export async function spawnAcrossOrganizations(d, grantChanges = {}, { now = new Date() } = {}) {
  const c = childOf(d);
  const p = parentOf(d);
  const childT = { ...templateOf(c), org_id: 'partner-org' };
  const grantBody = {
    grant_id: newAgentId(),
    grantor: 'partner-org',
    grantee: templateOf(p).org_id,
    template: childT.subject,
    allowed_scopes: [...childT.allowed_scopes],
    issued_at: now.toISOString(),
    ttl_seconds: 3600,
    max_spawns: 3,
  };
  const { ownerKey, paKey } = await authorityKeys(d);
  d.grant = await signEnvelope(grantBody, ownerKey, paKey);
  await reissueThroughRegistry(d, c, { org_id: 'partner-org' }, { now, grant: d.grant });
  if (Object.keys(grantChanges).length) {
    d.grant = await signEnvelope({ ...grantBody, ...grantChanges }, ownerKey, paKey);
  }
  if (d.policy?.body) {
    d.policy.body.org_id = 'partner-org';
    await resignPolicy(d);
  }
  if (inForceOf(d, childT.subject)) await setInForcePolicy(d, childT.subject, { org_id: 'partner-org' });
  return d.grant;
}

/**
 * A second child issued under the FIRST child's nonce, with the CA key. The
 * relying party refuses the chain (§10.5: the Registry accepts each nonce once).
 */
export async function issueSecondChildWithNonce(d) {
  const c = childOf(d);
  const second = JSON.parse(JSON.stringify(c));
  second.metadata.agent_id = newAgentId();
  const now = new Date();
  // The one member that must NOT be fresh: `spawn_nonce` is the first child's,
  // reused on purpose — that is the replay this scenario demonstrates.
  await issueRaw(d, second, {
    template: { subject: second.metadata.agent_id },
    spawn: { ...spawnOf(c), spawned_at: now.toISOString() },
    notBefore: now,
  });
  d.chain.push(second);
  return second;
}
