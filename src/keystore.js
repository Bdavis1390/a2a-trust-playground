/**
 * Agent private keys, held where the page's agents run and nowhere else.
 *
 * §19.11: "An implementation SHOULD hold agent private keys in storage from
 * which they cannot be exported. The private key belongs to the agent's
 * runtime." §9.4: the private key "stays with the party that generated it
 * and is never delivered with the certificate."
 *
 * Each key is a non-extractable CryptoKey, kept in this page's memory beside
 * the certificate issued for it and found by that certificate's serial. The
 * document carries the certificate only, so a document copied, exported or
 * pasted elsewhere carries no agent key, and a reload forgets them all.
 */

import { parseCertificate, serialHex } from './x509.js';

/** certificate serial → the agent's non-extractable private key */
const held = new Map();

/**
 * Keep an agent's private key beside its certificate. A certificate the page
 * cannot parse (a sabotage over the PEM cap, say) gets no key: nothing could
 * present it.
 */
export function holdAgentKey(certPem, privateKey) {
  let serial;
  try { serial = serialHex(parseCertificate(certPem)); } catch { return; }
  held.set(serial, privateKey);
}

/** The agent private key held for this certificate, or null when this page holds none. */
export function heldAgentKey(certPem) {
  try {
    return held.get(serialHex(parseCertificate(certPem))) ?? null;
  } catch {
    return null;
  }
}
