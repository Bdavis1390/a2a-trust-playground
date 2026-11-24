/**
 * Row 19 — §10.6, Delegated Requests (folds in row 9, check 3's algorithm rule).
 *
 * A stand-in delegation layer issues a token bound to the agent's certificate
 * key; the agent presents it with a DPoP proof; the relying party runs the six
 * checks in order. The scenarios §10.6's Consequences paragraph names are here:
 * a parent's token presented by its child, a replayed proof, renewal with a new
 * key, and the token that passes.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { buildDefaultDocument } from '../src/defaults.js';
import { privateKeyFromPem, publicKeyFromCertificate } from '../src/crypto-sign.js';
import { parseCertificate, serialHex, spiffeIdOf } from '../src/x509.js';
import {
  DelegationLayer, RelyingParty, dpopProof, signJws, jwkThumbprint, certificateThumbprint, certificateJwk,
  DELEGATION_ISSUER, RP_AUDIENCE,
} from '../src/delegation.js';
import { parentOf, childOf, reissueThroughRegistry } from '../src/scenarios.js';
import { DenyError } from '../src/errors.js';
import { heldAgentKey } from '../src/keystore.js';

const HTU = `${RP_AUDIENCE}/events`;
let d, now, layer, parent, child;

/** An agent of the document: its certificate and both halves of its key. */
async function agentOf(node) {
  return { certPem: node.cert_pem, signingKey: heldAgentKey(node.cert_pem),
    publicKey: await publicKeyFromCertificate(node.cert_pem), id: node.metadata.agent_id };
}
const rpFor = (opts = {}) => new RelyingParty({
  caPem: d.chain[0].cert_pem, crl: d.crl, issuers: { [DELEGATION_ISSUER]: layer.relyingPartyConfig() },
  startedAt: new Date(now.getTime() - 60_000), ...opts,
});
const tokenFor = (agent, o = {}) => layer.issueToken({ person: 'person-1', certPem: agent.certPem, clientId: `client-${agent.id}`, now, ...o });
const proofFor = (agent, token, o = {}) => dpopProof({ signingKey: agent.signingKey, certPem: agent.certPem, htm: 'GET', htu: HTU, token, now, ...o });
const present = (rp, agent, token, proof, o = {}) => rp.validate({ certPem: agent.certPem, token, proof, htm: 'GET', htu: HTU, now, ...o });
async function refusedAt(n, promise) {
  let e = null;
  try { await promise; } catch (x) { e = x; }
  expect(e, `expected check ${n} to refuse`).toBeInstanceOf(DenyError);
  expect(e.detail).toMatch(new RegExp(`^§10\\.6 check ${n}:`));
  return e;
}

beforeAll(async () => {
  now = new Date();
  d = await buildDefaultDocument({ now });
  layer = await DelegationLayer.create();
  parent = await agentOf(parentOf(d));
  child = await agentOf(childOf(d));
  layer.register(`client-${parent.id}`, parent.id);
  layer.register(`client-${child.id}`, child.id);
  layer.register(spiffeIdOf(parseCertificate(child.certPem)), child.id);
}, 30_000);

describe('§10.6 — a correctly bound token passes all six checks', () => {
  it('client_id form: checks 1 to 6 pass, in order, and the request is accepted', async () => {
    const token = await tokenFor(parent);
    const r = await present(rpFor(), parent, token, await proofFor(parent, token));
    expect(r.agentId).toBe(parent.id);
    expect(r.person).toBe('person-1');
    expect(r.checks.map((c) => [c.n, c.result])).toEqual([1, 2, 3, 4, 5, 6].map((n) => [n, 'PASS']));
  });
  it('token-exchange form: the outermost act.sub names the agent, mapped by registration', async () => {
    const token = await layer.issueToken({ person: 'person-1', certPem: child.certPem, actor: spiffeIdOf(parseCertificate(child.certPem)), now });
    expect((await present(rpFor(), child, token, await proofFor(child, token))).agentId).toBe(child.id);
  });
  it('the x5t#S256 form of cnf binds too', async () => {
    const token = await tokenFor(parent, { claims: { cnf: { 'x5t#S256': await certificateThumbprint(parent.certPem) } } });
    expect((await present(rpFor(), parent, token, await proofFor(parent, token))).agentId).toBe(parent.id);
  });
  it('the stand-in binds with the RFC 7638 thumbprint and expires no later than the certificate', async () => {
    const token = await tokenFor(parent, { lifetimeSeconds: 10 * 86400 });
    const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    expect(payload.cnf.jkt).toBe(await jwkThumbprint(await certificateJwk(parent.certPem)));
    expect(payload.exp * 1000).toBeLessThanOrEqual(parseCertificate(parent.certPem).notAfter.value.getTime());
  });
});

describe('§10.6 Consequences — tokens cannot pass between agents', () => {
  it('a parent\'s token presented by its spawned child, with the child\'s own valid proof, fails check 4', async () => {
    const token = await tokenFor(parent);
    await refusedAt(4, present(rpFor(), child, token, await proofFor(child, token)));
  });
  it('the same, with cnf rewritten to the child\'s key by a token the child cannot sign, fails check 3', async () => {
    const forged = await signJws({ typ: 'at+jwt', alg: 'ES256' }, { iss: DELEGATION_ISSUER, aud: RP_AUDIENCE, exp: Math.floor(now / 1000) + 60,
      client_id: `client-${parent.id}`, cnf: { jkt: await jwkThumbprint(await certificateJwk(child.certPem)) } }, child.signingKey);
    await refusedAt(3, present(rpFor(), child, forged, await proofFor(child, forged)));
  });
  it('a token naming the parent but bound to the child fails check 5', async () => {
    const token = await layer.issueToken({ person: 'person-1', certPem: child.certPem, clientId: `client-${parent.id}`, now });
    await refusedAt(5, present(rpFor(), child, token, await proofFor(child, token)));
  });
  it('replaying the holder\'s proof fails check 2', async () => {
    const rp = rpFor();
    const token = await tokenFor(parent);
    const proof = await proofFor(parent, token);
    await present(rp, parent, token, proof);
    await refusedAt(2, present(rp, parent, token, proof));
  });
  it('renewal with a new key ends every token bound to the old key: check 4', async () => {
    const renewed = structuredClone(d);
    const token = await tokenFor(parent);
    await reissueThroughRegistry(renewed, parentOf(renewed), {}, { now });
    const newParent = await agentOf(parentOf(renewed));
    const rp = new RelyingParty({ caPem: renewed.chain[0].cert_pem, crl: renewed.crl,
      issuers: { [DELEGATION_ISSUER]: layer.relyingPartyConfig() }, startedAt: new Date(now.getTime() - 60_000) });
    await refusedAt(4, present(rp, newParent, token, await proofFor(newParent, token)));
  });
});

describe('§10.6 check 1 — Identity', () => {
  it('a revoked certificate fails here', async () => {
    const token = await tokenFor(parent);
    const crl = { ...d.crl, certificates: [{ serial: serialHex(parseCertificate(parent.certPem)), revoked_at: now.toISOString(), reason: 'keyCompromise' }] };
    await refusedAt(1, present(rpFor({ crl }), parent, token, await proofFor(parent, token)));
  });
  it('an expired certificate fails here', async () => {
    const later = new Date(now.getTime() + 3 * 86400_000);
    const token = await tokenFor(parent);
    await refusedAt(1, present(rpFor(), parent, token, await proofFor(parent, token), { now: later }));
  });
});

describe('§10.6 check 2 — Possession', () => {
  it('a proof by a key other than the certificate\'s', async () => {
    const token = await tokenFor(parent);
    await refusedAt(2, present(rpFor(), parent, token, await proofFor(child, token)));
  });
  for (const [name, o, req] of [
    ['another htu', () => ({}), { htu: `${RP_AUDIENCE}/admin` }],
    ['another htm', () => ({}), { htm: 'POST' }],
    ['an iat outside the window', () => ({ now: new Date(now.getTime() - 5 * 60_000) }), {}],
  ]) {
    it(`a proof with ${name}`, async () => {
      const token = await tokenFor(parent);
      await refusedAt(2, present(rpFor(), parent, token, await proofFor(parent, token, o()), req));
    });
  }
  it('a proof whose ath is the hash of another token', async () => {
    const token = await tokenFor(parent);
    await refusedAt(2, present(rpFor(), parent, token, await proofFor(parent, await tokenFor(parent))));
  });
  it('a proof with alg none, or any algorithm but the one used with this key (check 3\'s rule, applied to the proof)', async () => {
    const token = await tokenFor(parent);
    const e = await refusedAt(2, present(rpFor(), parent, token, await proofFor(parent, token, { header: { alg: 'none' } })));
    expect(e.detail).toMatch(/none/);
    await refusedAt(2, present(rpFor(), parent, token, await proofFor(parent, token, { header: { alg: 'ES384' } })));
  });
  it('after a restart, a proof dated before it is refused: the record of accepted proofs does not survive', async () => {
    const token = await tokenFor(parent);
    const proof = await proofFor(parent, token);
    await refusedAt(2, present(rpFor({ startedAt: new Date(now.getTime() + 5_000) }), parent, token, proof, { now: new Date(now.getTime() + 6_000) }));
  });
});

describe('§10.6 check 3 — Token (row 9)', () => {
  it('alg none is refused', async () => {
    const t = await tokenFor(parent, { header: { alg: 'none' } });
    await refusedAt(3, present(rpFor(), parent, t, await proofFor(parent, t)));
  });
  it('an algorithm not configured for the issuer is refused, even when the key could produce it', async () => {
    const t = await tokenFor(parent, { header: { alg: 'ES384' } });
    await refusedAt(3, present(rpFor(), parent, t, await proofFor(parent, t)));
  });
  for (const [name, o] of [
    ['an issuer it does not accept', () => ({ claims: { iss: 'https://elsewhere.example' } })],
    ['another audience', () => ({ audience: 'https://other.example' })],
    ['an expired token', () => ({ now: new Date(now.getTime() - 3600_000), lifetimeSeconds: 60 })],
    ['a token not yet valid', () => ({ claims: { nbf: Math.floor(now / 1000) + 600 } })],
  ]) {
    it(`${name} is refused`, async () => {
      const t = await tokenFor(parent, o());
      await refusedAt(3, present(rpFor(), parent, t, await proofFor(parent, t)));
    });
  }
  it('a token whose signature does not verify', async () => {
    const t = await tokenFor(parent);
    const tampered = `${t.split('.')[0]}.${Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(t.split('.')[1], 'base64url')), sub: 'person-2' })).toString('base64url')}.${t.split('.')[2]}`;
    await refusedAt(3, present(rpFor(), parent, tampered, await proofFor(parent, tampered)));
  });
});

describe('§10.6 checks 5 and 6 — Actor and Lifetime', () => {
  it('a token with no configured client claim and no act fails check 5', async () => {
    const t = await tokenFor(parent, { claims: { client_id: undefined, azp: `client-${parent.id}` } });
    await refusedAt(5, present(rpFor(), parent, t, await proofFor(parent, t)));
  });
  it('an unregistered acting party fails check 5', async () => {
    const t = await tokenFor(parent, { clientId: 'client-unknown' });
    await refusedAt(5, present(rpFor(), parent, t, await proofFor(parent, t)));
  });
  it('the client is read from the one claim configured for the issuer: azp, when so configured', async () => {
    const t = await tokenFor(parent, { claims: { client_id: undefined, azp: `client-${parent.id}` } });
    const rp = rpFor({ issuers: { [DELEGATION_ISSUER]: layer.relyingPartyConfig({ clientClaim: 'azp' }) } });
    expect((await present(rp, parent, t, await proofFor(parent, t))).agentId).toBe(parent.id);
  });
  it('a token that outlives its certificate fails check 6', async () => {
    const exp = Math.floor(parseCertificate(parent.certPem).notAfter.value / 1000) + 3600;
    const t = await tokenFor(parent, { claims: { exp } });
    await refusedAt(6, present(rpFor(), parent, t, await proofFor(parent, t)));
  });
});

describe('§8.4 — the presenting agent\'s hours, on each delegated request', () => {
  it('outside the Hours of its policy in force, the request is refused', async () => {
    const t = await tokenFor(parent);
    const days = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU'];
    const day = days[((now.getUTCDay() + 6) % 7 + 3) % 7];
    const rp = rpFor({ policies: new Map([[parent.id, { hours: [`${day} 00:00-00:00`], hours_zone: 'UTC' }]]) });
    await expect(present(rp, parent, t, await proofFor(parent, t))).rejects.toMatchObject({ code: 'ERR_OUTSIDE_HOURS' });
  });
});
