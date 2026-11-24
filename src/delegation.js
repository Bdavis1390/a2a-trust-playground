/**
 * §10.6 — Delegated Requests: identity at every hop.
 *
 *   "Binding. A Delegation Token presented by an agent MUST carry a
 *   confirmation ("cnf") claim bound to that agent's certificate ... The key an
 *   agent uses to prove possession of a token MUST be the private key of its
 *   agent certificate."
 *
 *   "For every request that carries a Delegation Token, a relying party MUST
 *   perform each of the following checks and MUST refuse the request if any
 *   fails": 1 Identity, 2 Possession, 3 Token, 4 Binding, 5 Actor, 6 Lifetime.
 *
 * Three parts, all in the page:
 *
 *   DelegationLayer  a stand-in for the delegation layer, which this document
 *                    does not define: it issues ES256 JWT Delegation Tokens
 *                    naming the person (sub) and the agent (client_id mapped by
 *                    registration, or the outermost act.sub), bound to the
 *                    agent certificate's key (cnf.jkt, RFC 7638).
 *   dpopProof        what the agent presents beside the token (RFC 9449),
 *                    signed with its certificate's private key.
 *   RelyingParty     the six checks, in order, each refusal citing its check.
 *
 * Out of scope in a browser: the mutual-TLS form (RFC 8705) and opaque tokens
 * read through introspection (RFC 7662). Only the DPoP path is built.
 */

import { DenyError } from './errors.js';
import { parseJsonStrict, FRESHNESS_WINDOW_MS } from './validate-input.js';
import { validateCertificate, parseCertificate, subjectCN, serialHex, spiffeIdOf, publicKeyInfo } from './x509.js';
import { publicKeyFromCertificate } from './crypto-sign.js';
import { assertNotRevoked } from './bounds.js';
import { assertWithinHours } from './hours.js';
import { validatePem } from './validate-input.js';

/** The stand-in delegation layer's issuer identifier. */
export const DELEGATION_ISSUER = 'https://delegation.a2a-playground.invalid';
/** The relying party: its audience, and the base of every htu it accepts. */
export const RP_AUDIENCE = 'https://rp.a2a-playground.invalid';
/** The window in which a proof's iat is accepted, and a jti remembered: the §19.2 freshness window. */
export const PROOF_WINDOW_MS = FRESHNESS_WINDOW_MS;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
export const b64url = (bytes) => {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const B64URL = /^[A-Za-z0-9_-]*$/;
const fromB64url = (s) => {
  if (typeof s !== 'string' || !B64URL.test(s)) throw new Error('not base64url');
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t + '='.repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
};

/**
 * One JOSE algorithm per key type: "MUST use each key with exactly one
 * algorithm, refusing a header that names any other" (§10.6 check 3).
 */
const JOSE_BY_KEY = {
  'P-256': { alg: 'ES256', params: { name: 'ECDSA', hash: 'SHA-256' } },
  'P-384': { alg: 'ES384', params: { name: 'ECDSA', hash: 'SHA-384' } },
  Ed25519: { alg: 'EdDSA', params: { name: 'Ed25519' } },
  RSA: { alg: 'PS256', params: { name: 'RSA-PSS', saltLength: 32 } },
};
function keyType(key) {
  const a = key?.algorithm ?? {};
  if (a.name === 'ECDSA') return a.namedCurve;
  if (a.name === 'Ed25519') return 'Ed25519';
  if (a.name === 'RSA-PSS') return 'RSA';
  return null;
}
/** The one JOSE algorithm a key is used with. */
export function joseAlgFor(key) {
  const jose = JOSE_BY_KEY[keyType(key)];
  if (!jose) throw new Error('no JOSE algorithm for this key type');
  return jose;
}

/** RFC 7638 — the JWK SHA-256 thumbprint of a public key given as a JWK, base64url. */
export async function jwkThumbprint(jwk) {
  if (jwk === null || typeof jwk !== 'object') throw new Error('not a JWK');
  let members;
  if (jwk.kty === 'EC') members = { crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y };
  else if (jwk.kty === 'OKP') members = { crv: jwk.crv, kty: 'OKP', x: jwk.x };
  else if (jwk.kty === 'RSA') members = { e: jwk.e, kty: 'RSA', n: jwk.n };
  else throw new Error('unsupported JWK');
  if (Object.values(members).some((v) => typeof v !== 'string')) throw new Error('incomplete JWK');
  const canonical = JSON.stringify(Object.fromEntries(Object.keys(members).sort().map((k) => [k, members[k]])));
  return b64url(await sha256(enc.encode(canonical)));
}

/** RFC 8705 — "x5t#S256": the SHA-256 thumbprint of the certificate's DER, base64url. */
export async function certificateThumbprint(certPem) {
  return b64url(await sha256(validatePem(certPem, 'CERTIFICATE').der));
}

/**
 * The certificate's subject public key as a JWK (public members only). Read
 * from the subjectPublicKeyInfo: the key the relying party verifies with is
 * imported non-extractable, and a public key exported here reveals nothing.
 */
export async function certificateJwk(certPem) {
  const cert = parseCertificate(certPem);
  const info = publicKeyInfo(cert);
  const alg = info.type === 'EC' ? { name: 'ECDSA', namedCurve: info.curve }
    : info.type === 'Ed25519' ? { name: 'Ed25519' } : { name: 'RSA-PSS', hash: 'SHA-256' };
  const key = await crypto.subtle.importKey('spki', cert.subjectPublicKeyInfo.toSchema().toBER(false), alg, true, ['verify']);
  const jwk = await crypto.subtle.exportKey('jwk', key);
  if (jwk.kty === 'EC') return { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y };
  if (jwk.kty === 'OKP') return { kty: 'OKP', crv: jwk.crv, x: jwk.x };
  return { kty: 'RSA', n: jwk.n, e: jwk.e };
}

/** A compact JWS. `alg` is written as given, so a test can name the wrong one. */
export async function signJws(header, payload, signingKey, params = joseAlgFor(signingKey).params) {
  const input = `${b64url(enc.encode(JSON.stringify(header)))}.${b64url(enc.encode(JSON.stringify(payload)))}`;
  const sig = header.alg === 'none' ? new Uint8Array(0)
    : new Uint8Array(await crypto.subtle.sign(params, signingKey, enc.encode(input)));
  return `${input}.${b64url(sig)}`;
}

/** A compact JWS, decoded strictly: three parts, JSON objects, no duplicate members (§3). */
function decodeJws(compact) {
  if (typeof compact !== 'string') throw new Error('not a compact JWS');
  const parts = compact.split('.');
  if (parts.length !== 3) throw new Error('not three parts');
  const obj = (s) => {
    const v = parseJsonStrict(dec.decode(fromB64url(s)));
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('not a JSON object');
    return v;
  };
  return { header: obj(parts[0]), payload: obj(parts[1]), input: enc.encode(`${parts[0]}.${parts[1]}`), signature: fromB64url(parts[2]) };
}

const seconds = (d) => Math.floor(d.getTime() / 1000);
const randomId = () => b64url(crypto.getRandomValues(new Uint8Array(16)));

// ── The stand-in delegation layer ───────────────────────────────────────────

/**
 * Not defined by this document: "It does not define how the token is issued,
 * which person it names, or how that person consented; those belong to the
 * delegation layer." This one exists so the relying party's checks have
 * something real to check.
 */
export class DelegationLayer {
  constructor({ issuer, keys }) {
    this.issuer = issuer;
    this.keys = keys;
    /** acting-party identifier (client_id, or an act.sub) → agent identifier */
    this.registrations = new Map();
  }

  static async create({ issuer = DELEGATION_ISSUER } = {}) {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    return new DelegationLayer({ issuer, keys });
  }

  /** What a relying party configures for this issuer (§10.6 checks 3 and 5). */
  relyingPartyConfig({ clientClaim = 'client_id' } = {}) {
    return { publicKey: this.keys.publicKey, alg: 'ES256', clientClaim, registrations: new Map(this.registrations) };
  }

  /** Registration, "made before any token naming it is accepted". */
  register(actingParty, agentId) {
    this.registrations.set(actingParty, agentId);
  }

  /**
   * A Delegation Token for `person`, naming the agent by `client_id` (default)
   * or, in the token-exchange form, by the outermost act.sub; bound to the
   * agent certificate's key and expiring no later than that certificate.
   */
  async issueToken({ person, certPem, clientId = null, actor = null, audience = RP_AUDIENCE, now = new Date(),
    lifetimeSeconds = 300, claims = {}, header = {} }) {
    const cert = parseCertificate(certPem);
    const certEnd = seconds(cert.notAfter.value);
    const payload = {
      iss: this.issuer, sub: person, aud: audience, iat: seconds(now),
      exp: Math.min(seconds(now) + lifetimeSeconds, certEnd), jti: randomId(),
      cnf: { jkt: await jwkThumbprint(await certificateJwk(certPem)) },
      ...(actor ? { act: { sub: actor } } : { client_id: clientId }),
      ...claims,
    };
    return signJws({ typ: 'at+jwt', alg: 'ES256', ...header }, payload, this.keys.privateKey);
  }
}

/** §10.6 check 2 — the DPoP proof an agent presents with a token (RFC 9449 §4.2). */
export async function dpopProof({ signingKey, certPem, htm, htu, token, now = new Date(), jti = randomId(), header = {}, claims = {} }) {
  const jose = joseAlgFor(await publicKeyFromCertificate(certPem));
  const payload = { jti, htm, htu, iat: seconds(now), ath: b64url(await sha256(enc.encode(token))), ...claims };
  return signJws({ typ: 'dpop+jwt', alg: jose.alg, jwk: await certificateJwk(certPem), ...header }, payload, signingKey, jose.params);
}

// ── The relying party ───────────────────────────────────────────────────────

/** §10.6 — the six checks, by number. */
export const CHECK_NAMES = Object.freeze({ 1: 'Identity', 2: 'Possession', 3: 'Token', 4: 'Binding', 5: 'Actor', 6: 'Lifetime' });

const CODES = {
  1: 'ERR_DELEGATION_IDENTITY', 2: 'ERR_DELEGATION_POSSESSION', 3: 'ERR_DELEGATION_TOKEN',
  4: 'ERR_DELEGATION_BINDING', 5: 'ERR_DELEGATION_ACTOR', 6: 'ERR_DELEGATION_LIFETIME',
};
const refuse = (n, why) => new DenyError(CODES[n], `§10.6 check ${n}: ${why}`);
/** The check a refusal code belongs to. */
export const CHECK_OF_CODE = Object.freeze(Object.fromEntries(Object.entries(CODES).map(([n, code]) => [code, Number(n)])));

export class RelyingParty {
  /**
   * @param {object} opts
   * @param {string} opts.caPem          the trust anchor
   * @param {object} opts.issuers        iss → {publicKey, alg, clientClaim, registrations}
   * @param {object} [opts.crl]          revocation state (§14)
   * @param {Map}    [opts.policies]     agent → the body of its policy in force (§8.4)
   * @param {string} [opts.audience]
   * @param {Date}   [opts.startedAt]    when this relying party started: its record of accepted proofs begins here
   */
  constructor({ caPem, issuers, crl = { revoked: [], disabled: [] }, policies = new Map(), audience = RP_AUDIENCE,
    startedAt = new Date() }) {
    Object.assign(this, { caPem, issuers, crl, policies, audience, startedAt });
    /** jti → iat (ms) of every proof accepted within the window. */
    this.accepted = new Map();
  }

  /**
   * The six checks of §10.6, in order, for one request; then §8.4 for the
   * action itself. Returns the agent and person on success; throws the first
   * refusal, which names its check.
   */
  async validate(request) {
    const checks = [];
    try {
      return await this.#run(request, checks);
    } catch (e) {
      // The checks that passed before the refusal, so a reader sees how far it got.
      if (e instanceof DenyError) e.checks = checks;
      throw e;
    }
  }

  async #run({ certPem, token, proof, htm, htu, now = new Date() }, checks) {
    const pass = (n, detail) => checks.push({ n, result: 'PASS', detail });

    // 1 Identity — the presenting agent's certificate, as §7.1 and §14 require.
    let cert, template, agentId;
    try {
      cert = parseCertificate(certPem);
      agentId = subjectCN(cert);
      const r = await validateCertificate({ certPem, caPem: this.caPem, agentId, now, role: 'agent' });
      assertNotRevoked({ agentId, crl: this.crl, serial: serialHex(r.cert) });
      template = r.template;
    } catch (e) {
      throw refuse(1, e.detail || 'the certificate does not validate');
    }
    const certKey = await publicKeyFromCertificate(certPem);
    pass(1, `certificate of ${agentId} valid and not revoked`);

    // 2 Possession — a DPoP proof signed with that certificate's key.
    let p;
    try { p = decodeJws(proof); } catch (e) {
      if (e instanceof DenyError) throw refuse(2, e.detail);
      throw refuse(2, 'the DPoP proof is not a well-formed JWS');
    }
    const jose = joseAlgFor(certKey);
    if (p.header.typ !== 'dpop+jwt') throw refuse(2, 'the proof\'s typ is not dpop+jwt');
    if (p.header.alg !== jose.alg) {
      throw refuse(2, `the proof's alg ${JSON.stringify(p.header.alg)} is not ${jose.alg}, the one algorithm used with this key (the rule of check 3)`);
    }
    let jwkMatches = false;
    const certJkt = await jwkThumbprint(await certificateJwk(certPem));
    try { jwkMatches = (await jwkThumbprint(p.header.jwk)) === certJkt; } catch { jwkMatches = false; }
    if (!jwkMatches) throw refuse(2, 'the proof\'s key is not the agent certificate\'s key');
    if (!(await crypto.subtle.verify(jose.params, certKey, p.signature, p.input))) {
      throw refuse(2, 'the proof is not signed with the agent certificate\'s private key');
    }
    const { jti, iat } = p.payload;
    if (p.payload.htm !== htm || p.payload.htu !== htu) throw refuse(2, 'the proof\'s htm or htu is not this request\'s');
    if (p.payload.ath !== b64url(await sha256(enc.encode(token)))) throw refuse(2, 'the proof\'s ath is not the hash of the token presented');
    if (!Number.isInteger(iat) || Math.abs(iat * 1000 - now.getTime()) > PROOF_WINDOW_MS) {
      throw refuse(2, 'the proof\'s iat is outside the window in which it is accepted');
    }
    // "A relying party's record of accepted proofs MUST survive its restart, or
    // after a restart it MUST refuse proofs whose iat is earlier than the restart."
    if (iat * 1000 < this.startedAt.getTime() - 999) {
      throw refuse(2, 'the proof predates this relying party\'s restart, and its record of accepted proofs does not survive one');
    }
    if (typeof jti !== 'string' || jti.length === 0) throw refuse(2, 'the proof carries no jti');
    for (const [seen, seenIat] of this.accepted) if (now.getTime() - seenIat > 2 * PROOF_WINDOW_MS) this.accepted.delete(seen);
    if (this.accepted.has(jti)) throw refuse(2, 'a proof with this jti was already accepted: a replay');
    pass(2, 'DPoP proof signed with the certificate key, bound to this request and this token, not seen before');

    // 3 Token — its own validation, before any claim is read for checks 4 to 6.
    let t;
    try { t = decodeJws(token); } catch (e) {
      if (e instanceof DenyError) throw refuse(3, e.detail);
      throw refuse(3, 'the token is not a well-formed JWT');
    }
    const issuer = typeof t.payload.iss === 'string' ? this.issuers[t.payload.iss] : undefined;
    if (!issuer) throw refuse(3, 'the token\'s issuer is not one this relying party accepts');
    if (t.header.alg === 'none' || t.header.alg !== issuer.alg) {
      throw refuse(3, `alg ${JSON.stringify(t.header.alg)} is not the algorithm configured for this issuer (${issuer.alg})`);
    }
    if (!(await crypto.subtle.verify(JOSE_BY_KEY[keyType(issuer.publicKey)].params, issuer.publicKey, t.signature, t.input))) {
      throw refuse(3, 'the issuer\'s signature does not verify');
    }
    const c = t.payload;
    const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (!aud.includes(this.audience)) throw refuse(3, 'the token is not addressed to this relying party');
    if (!Number.isInteger(c.exp) || c.exp * 1000 <= now.getTime()) throw refuse(3, 'the token has expired, or carries no exp');
    if (c.nbf !== undefined && (!Number.isInteger(c.nbf) || c.nbf * 1000 > now.getTime())) throw refuse(3, 'the token is not yet valid');
    if (c.iat !== undefined && (!Number.isInteger(c.iat) || c.iat * 1000 > now.getTime() + PROOF_WINDOW_MS)) {
      throw refuse(3, 'the token is dated in the future');
    }
    pass(3, `token signed by ${c.iss} (${issuer.alg}), addressed here, within its times`);

    // 4 Binding — cnf names this certificate, by jkt or x5t#S256.
    const cnf = c.cnf;
    const bound = cnf !== null && typeof cnf === 'object' && !Array.isArray(cnf) && (
      (typeof cnf.jkt === 'string' && cnf.jkt === certJkt)
      || (typeof cnf['x5t#S256'] === 'string' && cnf['x5t#S256'] === await certificateThumbprint(certPem)));
    if (!bound) throw refuse(4, 'the token\'s cnf does not name this certificate\'s key');
    pass(4, 'cnf binds the token to this certificate');

    // 5 Actor — the outermost act.sub, else the one configured client claim, mapped by registration.
    let actingParty;
    if (c.act !== undefined) {
      if (c.act === null || typeof c.act !== 'object' || Array.isArray(c.act) || typeof c.act.sub !== 'string') {
        throw refuse(5, 'the token\'s act claim carries no sub');
      }
      actingParty = c.act.sub;
    } else {
      actingParty = c[issuer.clientClaim];
      if (typeof actingParty !== 'string') throw refuse(5, `the token carries no ${issuer.clientClaim}, the claim configured for this issuer`);
    }
    const registered = issuer.registrations.get(actingParty);
    if (registered === undefined) throw refuse(5, 'the acting party is not registered for this issuer');
    if (registered !== agentId) throw refuse(5, 'the token\'s acting party is registered to another agent than this certificate\'s');
    pass(5, 'the acting party is this certificate\'s agent');

    // 6 Lifetime — the token does not expire after the certificate does.
    if (c.exp * 1000 > cert.notAfter.value.getTime()) throw refuse(6, 'the token outlives the certificate it is bound to');
    pass(6, 'the token expires no later than the certificate');

    // §8.4 — the action itself is authorized only inside the agent's hours.
    assertWithinHours({ template, policy: this.policies.get(agentId) ?? null, now });

    this.accepted.set(jti, iat * 1000);
    return { agentId, person: c.sub, spiffeId: spiffeIdOf(cert), checks };
  }
}
