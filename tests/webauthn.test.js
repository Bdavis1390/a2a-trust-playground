/**
 * Row 20 — §9.3, the WebAuthn form of the Owner signature (verification).
 *
 *   "A relying party MUST verify an Owner signature in this form exactly when
 *   the Owner certificate carries that key purpose, and in the form of Table 2
 *   exactly when it does not; it MUST refuse a signature in either form under
 *   the other's certificate."
 *
 *   "A relying party MUST check, in this order, and refuse at the first
 *   failure" — the six checks.
 *
 *   "a relying party MUST parse it under the duplicate member rule of Section 3
 *   and match its members by exact name, without case folding."
 *
 *   "An owner value MAY be the subject common name of more than one Owner
 *   certificate ... A record of an Owner signature MUST identify the
 *   certificate that made it, for example by the SHA-256 digest of the
 *   certificate."
 *
 * Signatures are made by the software authenticator in tests/support.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { issueCertificate, toPem, generateKeyPair } from '../src/mint.js';
import { buildDefaultDocument } from '../src/defaults.js';
import { runPipeline } from '../src/pipeline.js';
import { OID, WEBAUTHN_OWNER_KP_OID, parseCertificate, subjectCN } from '../src/x509.js';
import { privateKeyFromPem, signBody, contentHash } from '../src/crypto-sign.js';
import { verifyOwnerSignature, certificateSha256, WEBAUTHN_CONFIG } from '../src/webauthn.js';
import { webauthnOwnerSig } from './support/webauthn.js';
import { DenyError } from '../src/errors.js';

const body = { subject: '019b3c8e-2f10-7a4b-9c6d-3e5f7a9b1c2d', version: 3 };
let d0, credential, webauthnOwnerPem, plainOwnerPem, caKey, now;

async function ownerCert(publicKey, keyPurposes) {
  const caCert = parseCertificate(d0.chain[0].cert_pem);
  return toPem(await issueCertificate({
    commonName: 'owner-authority', subjectPublicKey: publicKey,
    issuer: { commonName: subjectCN(caCert), privateKey: caKey },
    notBefore: now, notAfter: new Date(now.getTime() + 3600_000), extKeyUsage: keyPurposes,
  }));
}

/** Re-sign every policy envelope: owner_sig by the authenticator, pa_sig as Table 2. */
async function resignWithAuthenticator(d, signingKey, ownerOverrides = {}) {
  const paKey = await privateKeyFromPem(d.authorities.pa.key_pem);
  const sign = async (b) => ({
    body: b, owner_sig: await webauthnOwnerSig(b, signingKey, ownerOverrides),
    pa_sig: await signBody(b, paKey), content_hash: await contentHash(b),
  });
  d.policy = await sign(d.policy.body);
  d.policies = await Promise.all(d.policies.map((p) => sign(p.body)));
  return d;
}

beforeAll(async () => {
  now = new Date();
  d0 = await buildDefaultDocument({ now });
  caKey = await privateKeyFromPem(d0.chain[0].key_pem);
  credential = await generateKeyPair();
  webauthnOwnerPem = await ownerCert(credential.publicKey, [OID.clientAuth, WEBAUTHN_OWNER_KP_OID]);
  plainOwnerPem = await ownerCert(credential.publicKey, [OID.clientAuth]);
}, 30_000);

const refusesCheck = async (n, sig, pem = webauthnOwnerPem) => {
  let e = null;
  try { await verifyOwnerSignature({ body, ownerSig: sig, ownerCertPem: pem }); } catch (x) { e = x; }
  expect(e, `expected check ${n} to refuse`).toBeInstanceOf(DenyError);
  expect(e.code).toBe('ERR_WEBAUTHN_SIG');
  expect(e.detail).toMatch(new RegExp(`check ${n}`));
};

describe('§9.3 — the six checks, in order, refusing at the first failure', () => {
  it('a well-formed WebAuthn Owner signature verifies', async () =>
    expect(await verifyOwnerSignature({ body, ownerSig: await webauthnOwnerSig(body, credential.privateKey), ownerCertPem: webauthnOwnerPem })).toBe(true));
  it('check 1 — the client data type is webauthn.get', async () =>
    refusesCheck(1, await webauthnOwnerSig(body, credential.privateKey, { type: 'webauthn.create' })));
  it('check 1 — members are matched by exact name: "TYPE" is not "type"', async () =>
    refusesCheck(1, await webauthnOwnerSig(body, credential.privateKey, {
      clientDataText: JSON.stringify({ TYPE: 'webauthn.get', challenge: 'x', origin: WEBAUTHN_CONFIG.origin }) })));
  it('check 2 — the challenge is the SHA-256 of the signed body\'s JCS octets', async () =>
    refusesCheck(2, await webauthnOwnerSig({ ...body, version: 4 }, credential.privateKey)));
  it('check 3 — the origin configured for the Registry', async () =>
    refusesCheck(3, await webauthnOwnerSig(body, credential.privateKey, { origin: 'https://evil.example' })));
  it('check 3 — crossOrigin absent or false', async () => {
    expect(await verifyOwnerSignature({ body, ownerSig: await webauthnOwnerSig(body, credential.privateKey, { crossOrigin: false }), ownerCertPem: webauthnOwnerPem })).toBe(true);
    await refusesCheck(3, await webauthnOwnerSig(body, credential.privateKey, { crossOrigin: true }));
  });
  it('check 4 — the rpIdHash is the SHA-256 of the configured relying party identifier', async () =>
    refusesCheck(4, await webauthnOwnerSig(body, credential.privateKey, { rpId: 'evil.example' })));
  it('check 5 — both user presence and user verification', async () => {
    await refusesCheck(5, await webauthnOwnerSig(body, credential.privateKey, { flags: 0x01 }));
    await refusesCheck(5, await webauthnOwnerSig(body, credential.privateKey, { flags: 0x04 }));
  });
  it('check 6 — the signature under the Owner certificate\'s key: another key does not verify', async () => {
    const other = await generateKeyPair();
    expect(await verifyOwnerSignature({ body, ownerSig: await webauthnOwnerSig(body, other.privateKey), ownerCertPem: webauthnOwnerPem })).toBe(false);
  });
});

describe('§9.3 — parsing the client data and the owner_sig form', () => {
  it('a duplicate member in the client data is refused (§3): "keeps the last of two crossOrigin members" no longer passes', async () => {
    const cd = `{"type":"webauthn.get","challenge":"x","origin":"${WEBAUTHN_CONFIG.origin}","crossOrigin":true,"crossOrigin":false}`;
    let e = null;
    try { await verifyOwnerSignature({ body, ownerSig: await webauthnOwnerSig(body, credential.privateKey, { clientDataText: cd }), ownerCertPem: webauthnOwnerPem }); } catch (x) { e = x; }
    expect(e?.code).toBe('ERR_DUPLICATE_MEMBER');
  });
  for (const [name, o] of [
    ['an extra member', { extraMembers: { note: 'x' } }],
    ['a signature that is not DER', { der: new Uint8Array(64).fill(1) }],
  ]) {
    it(`refuses an owner_sig with ${name}`, async () => {
      let e = null;
      try { await verifyOwnerSignature({ body, ownerSig: await webauthnOwnerSig(body, credential.privateKey, o), ownerCertPem: webauthnOwnerPem }); } catch (x) { e = x; }
      expect(e?.code).toBe('ERR_WEBAUTHN_SIG');
    });
  }
  it('refuses an owner_sig that is not base64 of JCS', async () => {
    const notJcs = Buffer.from('{ "signature": "x" }').toString('base64');
    let e = null;
    try { await verifyOwnerSignature({ body, ownerSig: notJcs, ownerCertPem: webauthnOwnerPem }); } catch (x) { e = x; }
    expect(e?.code).toBe('ERR_WEBAUTHN_SIG');
  });
});

describe('§9.3 — the form follows the certificate, and the other form is refused', () => {
  it('a Table 2 signature under an Owner certificate carrying the WebAuthn key purpose is refused', async () => {
    let e = null;
    try { await verifyOwnerSignature({ body, ownerSig: await signBody(body, credential.privateKey), ownerCertPem: webauthnOwnerPem }); } catch (x) { e = x; }
    expect(e?.code).toBe('ERR_WEBAUTHN_SIG');
  });
  it('a WebAuthn-form signature under an Owner certificate without it is refused', async () => {
    let e = null;
    try { await verifyOwnerSignature({ body, ownerSig: await webauthnOwnerSig(body, credential.privateKey), ownerCertPem: plainOwnerPem }); } catch (x) { e = x; }
    expect(e?.code).toBe('ERR_WEBAUTHN_SIG');
  });
  it('a Table 2 signature under a certificate without it verifies as before', async () =>
    expect(await verifyOwnerSignature({ body, ownerSig: await signBody(body, credential.privateKey), ownerCertPem: plainOwnerPem })).toBe(true));
});

describe('§9.3 through the walk: policies signed by a WebAuthn Owner', () => {
  const clone = (d) => JSON.parse(JSON.stringify(d));
  const withWebAuthnOwner = (d) => { d.authorities.owner = { common_name: 'owner-authority', cert_pem: webauthnOwnerPem }; return d; };

  it('passes, and the record names the Owner certificate that signed, by its SHA-256', async () => {
    const d = await resignWithAuthenticator(withWebAuthnOwner(clone(d0)), credential.privateKey);
    const r = await runPipeline({ document: d, now });
    expect(r.verdict).toBe('PASS');
    const sha = await certificateSha256(webauthnOwnerPem);
    expect(r.stages.find((s) => s.n === 4).detail).toContain(sha);
  });
  it('a policy whose authenticator data lacks user verification is refused, citing §9.3', async () => {
    const d = await resignWithAuthenticator(withWebAuthnOwner(clone(d0)), credential.privateKey, { flags: 0x01 });
    const r = await runPipeline({ document: d, now });
    expect([r.error_code, r.draft_section]).toEqual(['ERR_WEBAUTHN_SIG', '9.3']);
  });
  it('an owner value naming a role: any holder may sign, and the record names which one did', async () => {
    const second = await generateKeyPair();
    const secondPem = await ownerCert(second.publicKey, [OID.clientAuth, WEBAUTHN_OWNER_KP_OID]);
    const d = withWebAuthnOwner(clone(d0));
    d.authorities.other_owners = [{ common_name: 'owner-authority', cert_pem: secondPem }];
    await resignWithAuthenticator(d, second.privateKey);
    const r = await runPipeline({ document: d, now });
    expect(r.verdict).toBe('PASS');
    expect(r.stages.find((s) => s.n === 4).detail).toContain(await certificateSha256(secondPem));
  });
  it('a holder of another owner value cannot sign for this one (§9.2: the CN binds the owner value)', async () => {
    const stranger = await generateKeyPair();
    const caCert = parseCertificate(d0.chain[0].cert_pem);
    const strangerPem = await toPem(await issueCertificate({
      commonName: 'someone-else', subjectPublicKey: stranger.publicKey,
      issuer: { commonName: subjectCN(caCert), privateKey: caKey },
      notBefore: now, notAfter: new Date(now.getTime() + 3600_000), extKeyUsage: [OID.clientAuth, WEBAUTHN_OWNER_KP_OID],
    }));
    const d = withWebAuthnOwner(clone(d0));
    d.authorities.other_owners = [{ common_name: 'someone-else', cert_pem: strangerPem }];
    await resignWithAuthenticator(d, stranger.privateKey);
    expect((await runPipeline({ document: d, now })).error_code).toBe('ERR_OWNER_CERT_MISMATCH');
  });
});

describe('§9.3 at the Registry: a template attested in the WebAuthn form (§9.2)', () => {
  it('issues from a template whose Owner signature is in the WebAuthn form, and refuses the Table 2 form under that certificate', async () => {
    const { Registry, newAgentId } = await import('../src/mint.js');
    const { templateFor } = await import('../src/defaults.js');
    const registry = await Registry.create({ now });
    const holder = await generateKeyPair();
    const pem = await toPem(await issueCertificate({
      commonName: 'owner-authority', subjectPublicKey: holder.publicKey, issuer: registry.issuer,
      notBefore: now, notAfter: new Date(now.getTime() + 3600_000), extKeyUsage: [OID.clientAuth, WEBAUTHN_OWNER_KP_OID],
    }));
    registry.authorities.owner = { ...registry.authorities.owner, cert: parseCertificate(pem), cert_pem: pem };
    const t = templateFor({ subject: newAgentId(), scopes: ['read:events'] });
    const attested = {
      body: t, owner_sig: await webauthnOwnerSig(t, holder.privateKey),
      pa_sig: await signBody(t, registry.authorities.pa.privateKey),
    };
    expect((await registry.issue(attested, { now })).agent_id).toBe(t.subject);
    const tableTwo = { ...attested, owner_sig: await signBody(t, holder.privateKey) };
    await expect(registry.issue(tableTwo, { now })).rejects.toMatchObject({ code: 'ERR_WEBAUTHN_SIG' });
  });
});
