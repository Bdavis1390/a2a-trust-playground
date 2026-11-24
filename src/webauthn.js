/**
 * §9.3 — the WebAuthn form of the Owner signature, and the choice of form.
 *
 * "A relying party MUST verify an Owner signature in this form exactly when
 * the Owner certificate carries that key purpose, and in the form of Table 2
 * exactly when it does not; it MUST refuse a signature in either form under
 * the other's certificate."
 *
 * In this form owner_sig is base64 of the JCS serialization of
 * {authenticator_data, client_data_json, signature}, each base64url without
 * padding; signature is the authenticator's DER Ecdsa-Sig-Value over
 * authenticatorData || SHA-256(clientDataJSON). The six checks run in the
 * order §9.3 gives and refuse at the first failure. The client data is parsed
 * under the duplicate member rule of §3, its members matched by exact name.
 *
 * The page verifies this form; it does not run a security-key ceremony.
 */

import { DenyError } from './errors.js';
import { canonicalize } from './canonical.js';
import { preimage, publicKeyFromCertificate, verifyBody } from './crypto-sign.js';
import { parseCertificate, WEBAUTHN_OWNER_KP_OID, OID } from './x509.js';
import { parseJsonStrict, validatePem } from './validate-input.js';
import { bytesToHex } from './encoding.js';

/**
 * The origin and relying party identifier configured for the Registry that
 * issues the playground's Owner certificates (§9.3 checks 3 and 4).
 */
export const WEBAUTHN_CONFIG = Object.freeze({ origin: 'https://a2a-playground.invalid', rpId: 'a2a-playground.invalid' });

const FORM_MEMBERS = ['authenticator_data', 'client_data_json', 'signature'];
const B64URL = /^[A-Za-z0-9_-]+$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const utf8 = new TextDecoder('utf-8', { fatal: true });

const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const b64urlEncode = (bytes) => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const b64urlDecode = (s) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t + '='.repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
};
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

const notTheForm = (why) => new DenyError('ERR_WEBAUTHN_SIG', `the Owner signature is not in the WebAuthn form of §9.3: ${why}`);
const check = (n, why) => new DenyError('ERR_WEBAUTHN_SIG', `§9.3 check ${n}: ${why}`);

/** Does this Owner certificate carry the WebAuthn Owner key purpose (EKU 1.3.6.1.4.1.67648.3)? */
export function isWebAuthnOwner(cert) {
  return (cert.extensions ?? []).some((ext) => ext.extnID === OID.extKeyUsage
    && (ext.parsedValue?.keyPurposes ?? []).includes(WEBAUTHN_OWNER_KP_OID));
}

/** §9.3 — "for example by the SHA-256 digest of the certificate": how a record names the signer. */
export async function certificateSha256(pem) {
  return bytesToHex(await sha256(validatePem(pem, 'CERTIFICATE').der));
}

/** The JSON text an owner_sig carries, if it decodes to one; null otherwise. */
function decodedText(ownerSig) {
  if (typeof ownerSig !== 'string' || !B64.test(ownerSig)) return null;
  try { return utf8.decode(Uint8Array.from(atob(ownerSig), (c) => c.charCodeAt(0))); } catch { return null; }
}

/** The three members of the WebAuthn form, decoded, or a refusal. */
function decodeForm(ownerSig) {
  const text = decodedText(ownerSig);
  if (text === null) throw notTheForm('owner_sig is not base64 of UTF-8 text');
  let obj;
  try { obj = parseJsonStrict(text); } catch (e) {
    if (e instanceof DenyError) throw e;          // a duplicate member (§3)
    throw notTheForm('owner_sig does not decode to JSON');
  }
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)
      || Object.keys(obj).length !== FORM_MEMBERS.length || FORM_MEMBERS.some((k) => !Object.hasOwn(obj, k))) {
    throw notTheForm('it carries exactly authenticator_data, client_data_json and signature');
  }
  if (FORM_MEMBERS.some((k) => typeof obj[k] !== 'string' || !B64URL.test(obj[k]))) {
    throw notTheForm('each member is base64url without padding');
  }
  if (canonicalize(obj) !== text) throw notTheForm('owner_sig is not the base64 of the object\'s JCS serialization');
  return {
    authData: b64urlDecode(obj.authenticator_data),
    clientDataJson: b64urlDecode(obj.client_data_json),
    der: b64urlDecode(obj.signature),
  };
}

/** A strict DER Ecdsa-Sig-Value (RFC 3279) to the raw r||s WebCrypto verifies, or null. */
function derToRaw(der) {
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) return null;
  const out = [];
  let i = 2;
  for (let n = 0; n < 2; n++) {
    if (der[i] !== 0x02) return null;
    const len = der[i + 1];
    if (len < 1 || len > 33 || i + 2 + len > der.length) return null;
    let v = der.slice(i + 2, i + 2 + len);
    if (v[0] & 0x80) return null;                                  // negative
    if (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) return null; // not minimal
    if (v[0] === 0 && v.length > 1) v = v.slice(1);
    if (v.length > 32) return null;
    out.push(Uint8Array.from([...new Uint8Array(32 - v.length), ...v]));
    i += 2 + len;
  }
  return i === der.length ? Uint8Array.from([...out[0], ...out[1]]) : null;
}

/**
 * Verify an Owner signature in the form its certificate dictates. Returns
 * false when the signature does not verify under the certificate's key;
 * refuses (ERR_WEBAUTHN_SIG) the wrong form, a malformed WebAuthn form, and
 * checks 1 to 5 of §9.3.
 */
export async function verifyOwnerSignature({ body, ownerSig, ownerCertPem, config = WEBAUTHN_CONFIG }) {
  const cert = parseCertificate(ownerCertPem);
  const key = await publicKeyFromCertificate(ownerCertPem);
  if (!isWebAuthnOwner(cert)) {
    if (decodedText(ownerSig)?.startsWith('{')) {
      throw new DenyError('ERR_WEBAUTHN_SIG',
        'a WebAuthn-form Owner signature under an Owner certificate that does not carry the WebAuthn Owner key purpose (§9.3)');
    }
    return verifyBody(body, ownerSig, key);
  }
  if (key.algorithm?.name !== 'ECDSA' || key.algorithm?.namedCurve !== 'P-256') {
    throw new DenyError('ERR_WEBAUTHN_SIG', 'a WebAuthn Owner key is P-256 (§9.3 check 6)');
  }
  const { authData, clientDataJson, der } = decodeForm(ownerSig);

  let clientData;
  try { clientData = parseJsonStrict(utf8.decode(clientDataJson)); } catch (e) {
    if (e instanceof DenyError) throw e;
    throw notTheForm('client_data_json is not UTF-8 JSON');
  }
  if (clientData === null || typeof clientData !== 'object' || Array.isArray(clientData)) {
    throw notTheForm('client_data_json is not a JSON object');
  }
  const has = (k) => Object.hasOwn(clientData, k);

  if (!has('type') || clientData.type !== 'webauthn.get') throw check(1, 'the client data type is not "webauthn.get"');
  const challenge = b64urlEncode(await sha256(preimage(body)));
  if (!has('challenge') || clientData.challenge !== challenge) {
    throw check(2, 'the challenge is not the SHA-256 of the signed body\'s JCS octets');
  }
  if (!has('origin') || clientData.origin !== config.origin || (has('crossOrigin') && clientData.crossOrigin !== false)) {
    throw check(3, 'the origin is not the Registry\'s, or crossOrigin is present and not false');
  }
  if (authData.length < 37 || !equal(authData.slice(0, 32), await sha256(new TextEncoder().encode(config.rpId)))) {
    throw check(4, 'the rpIdHash is not the SHA-256 of the Registry\'s relying party identifier');
  }
  if (!(authData[32] & 0x01) || !(authData[32] & 0x04)) {
    throw check(5, 'the authenticator data does not show both user presence (UP) and user verification (UV)');
  }
  const raw = derToRaw(der);
  if (!raw) throw notTheForm('the signature is not a DER Ecdsa-Sig-Value');
  const signed = Uint8Array.from([...authData, ...(await sha256(clientDataJson))]);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, signed);
}

/**
 * §9.3 — "An owner value MAY be the subject common name of more than one Owner
 * certificate ... any of them may then sign." Of the Owner certificates the
 * relying party holds, the one whose key verifies the signature, or null. The
 * caller then binds its subject common name to the owner value (§9.2).
 */
export async function findOwnerSigner({ body, ownerSig, ownerCertPems }) {
  for (const pem of ownerCertPems) {
    if (await verifyOwnerSignature({ body, ownerSig, ownerCertPem: pem })) return pem;
  }
  return null;
}
