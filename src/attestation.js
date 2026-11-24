/**
 * A template's attestation envelope (§9.2), where a chain document carries one
 * beside the certificate issued from it.
 *
 * §12.1: "When the rules a Registry or a relying party verifies against
 * change, so that an existing attestation no longer passes them, that
 * attestation is not grandfathered: certificates issued under it MUST be
 * refused under the new rules." A relying party holding the envelope checks
 * it under its own rules. One without it learns through revocation: the
 * Registry revokes the certificates issued under an attestation that fails
 * (§14).
 *
 * The attesters are the certificates whose keys verify owner_sig and pa_sig.
 * The relying party has no authenticated time of attestation for a carried
 * envelope, so it validates them, as §9.4 requires of it, "as of the notBefore
 * of the certificate being validated".
 */

import { DenyError } from './errors.js';
import { canonicalize } from './canonical.js';
import { publicKeyFromCertificate, verifyBody, suiteForKey } from './crypto-sign.js';
import { validateCertificate, parseCertificate, subjectCN, serialHex } from './x509.js';
import { assertSignerNotRevoked } from './bounds.js';
import { findOwnerSigner } from './webauthn.js';

const TEMPLATE_ENVELOPE_FIELDS = ['body', 'owner_sig', 'pa_sig'];

/**
 * @param {object} opts
 * @param {object} opts.envelope        the attestation the chain node carries
 * @param {object} opts.template        the Agent Template members read from the verified certificate
 * @param {Date}   opts.certNotBefore   that certificate's notBefore
 * @param {object} opts.authorities     the document's Owner and Policy Authority certificates
 * @param {object} opts.caCert          the validated trust anchor
 * @param {Array}  opts.signers         crl.signers
 * @param {string[]} opts.rows          the Table 2 rows this relying party supports
 */
export async function assertCarriedAttestation({ envelope, template, certNotBefore, authorities, caCert, signers, rows }) {
  if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new DenyError('ERR_TEMPLATE_SIGNATURE', 'the attestation the document carries is not an envelope');
  }
  const stray = Object.keys(envelope).filter((k) => !TEMPLATE_ENVELOPE_FIELDS.includes(k)).sort();
  if (stray.length) {
    throw new DenyError('ERR_ENVELOPE_MEMBER',
      `a template's attestation envelope carries ${stray.join(', ')}; §11.6 gives content_hash to a policy only`);
  }
  if (!envelope.owner_sig || !envelope.pa_sig) {
    throw new DenyError('ERR_TEMPLATE_SIGNATURE',
      `the carried attestation has ${envelope.owner_sig ? 'no Policy Authority' : 'no Owner'} signature`);
  }
  // It must attest THIS certificate's template: the same JCS octets.
  let same = false;
  try { same = canonicalize(envelope.body) === canonicalize(template); } catch { same = false; }
  if (!same) {
    throw new DenyError('ERR_TEMPLATE_SIGNATURE', 'the attestation the document carries is not of this certificate\'s template');
  }

  // The Owner certificates held (an owner value may name a role, §9.3) and
  // the Policy Authority's: the attesters are those whose keys verify.
  const ownerPems = [authorities?.owner?.cert_pem, ...(authorities?.other_owners ?? []).map((o) => o?.cert_pem)].filter(Boolean);
  for (const [role, label, sig] of [['owner', 'Owner', envelope.owner_sig], ['pa', 'Policy Authority', envelope.pa_sig]]) {
    const candidates = role === 'owner' ? ownerPems : [authorities?.pa?.cert_pem].filter(Boolean);
    if (!candidates.length) {
      throw new DenyError('ERR_TEMPLATE_SIGNATURE', `the document carries no ${label} certificate to verify the attestation with`);
    }
    for (const candidate of candidates) {
      const row = suiteForKey(await publicKeyFromCertificate(candidate)).type;
      if (!rows.includes(row)) {
        throw new DenyError('ERR_NOT_GRANDFATHERED',
          `the template was attested with a ${row} ${label} key, a row of Table 2 this relying party does not support (§3.1); the attestation is not grandfathered`);
      }
    }
    const pem = role === 'owner'
      ? await findOwnerSigner({ body: envelope.body, ownerSig: sig, ownerCertPems: candidates })
      : ((await verifyBody(envelope.body, sig, await publicKeyFromCertificate(candidates[0]))) ? candidates[0] : null);
    if (!pem) {
      throw new DenyError('ERR_TEMPLATE_SIGNATURE',
        `the ${label} signature of the carried attestation does not verify under the document's ${label} certificate`);
    }
    const cert = parseCertificate(pem);
    if (role === 'owner' && subjectCN(cert) !== template.owner) {
      throw new DenyError('ERR_OWNER_CERT_MISMATCH', 'the Owner certificate that signed the attestation does not name the template owner');
    }
    try {
      await validateCertificate({ certPem: pem, caCert, agentId: subjectCN(cert), now: certNotBefore, role: 'authority' });
    } catch (e) {
      throw new DenyError('ERR_AUTHORITY_CHAIN',
        `${label} certificate as of ${certNotBefore.toISOString()}: ${e.detail || e.message}`);
    }
    assertSignerNotRevoked({ serial: serialHex(cert), signers, at: certNotBefore, label });
  }
}
