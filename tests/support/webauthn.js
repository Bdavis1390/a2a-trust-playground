/**
 * A software authenticator for the tests: produces an Owner signature in the
 * WebAuthn form of draft §9.3, the way a security key and a browser would,
 * from a P-256 key held in WebCrypto. Every part can be overridden, so a test
 * can build the exact malformation it means to show refused.
 *
 * owner_sig = base64( JCS({ authenticator_data, client_data_json, signature }) ),
 * each member base64url without padding; signature is the DER Ecdsa-Sig-Value
 * the authenticator produces, over authenticatorData || SHA-256(clientDataJSON).
 */
import { canonicalize } from '../../src/canonical.js';
import { preimage } from '../../src/crypto-sign.js';
import { WEBAUTHN_CONFIG } from '../../src/webauthn.js';

const enc = new TextEncoder();
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
export const b64url = (bytes) => Buffer.from(bytes).toString('base64url');

/** Raw r||s (64 octets) to a DER Ecdsa-Sig-Value. */
export function rawToDer(raw) {
  const int = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.slice(i);
    if (v[0] & 0x80) v = Uint8Array.from([0, ...v]);
    return Uint8Array.from([0x02, v.length, ...v]);
  };
  const r = int(raw.slice(0, 32));
  const s = int(raw.slice(32));
  return Uint8Array.from([0x30, r.length + s.length, ...r, ...s]);
}

/**
 * @param {object} body          the signed document's body
 * @param {CryptoKey} signingKey the credential's private key (P-256)
 * @param {object} [o]           overrides: type, challenge, origin, crossOrigin, rpId, flags,
 *                               clientDataText (the exact JSON text), extraMembers, der (signature bytes)
 */
export async function webauthnOwnerSig(body, signingKey, o = {}) {
  const rpId = o.rpId ?? WEBAUTHN_CONFIG.rpId;
  const challenge = o.challenge ?? b64url(await sha256(preimage(body)));
  const clientData = { type: o.type ?? 'webauthn.get', challenge, origin: o.origin ?? WEBAUTHN_CONFIG.origin };
  if (o.crossOrigin !== undefined) clientData.crossOrigin = o.crossOrigin;
  const clientDataJson = enc.encode(o.clientDataText ?? JSON.stringify(clientData));
  const authData = Uint8Array.from([...(await sha256(enc.encode(rpId))), o.flags ?? 0x05, 0, 0, 0, 1]);
  const signed = Uint8Array.from([...authData, ...(await sha256(clientDataJson))]);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, signed));
  const form = {
    authenticator_data: b64url(authData),
    client_data_json: b64url(clientDataJson),
    signature: b64url(o.der ?? rawToDer(raw)),
    ...(o.extraMembers ?? {}),
  };
  return Buffer.from(canonicalize(form), 'utf8').toString('base64');
}
