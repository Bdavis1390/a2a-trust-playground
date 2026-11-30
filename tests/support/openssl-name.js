/**
 * A certificate's name as OpenSSL parses it, compared by its components rather
 * than by OpenSSL's default display, which changes between versions (OpenSSL
 * 3.0 prints `C = US, O = ...`; later versions print `C=US, O=...`).
 *
 * Asks for RFC 2253 output (`-nameopt RFC2253`), a defined format, and parses
 * it. Returns the RDNs in ENCODING order (RFC 2253 lists them in reverse), each
 * an array of its { name, value } attributes: more than one is a multi-valued RDN.
 */
import { execFileSync } from 'node:child_process';

/** Split on `sep` where it is not escaped with a backslash. */
function splitUnescaped(s, sep) {
  const parts = [];
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\') { cur += s[i] + (s[i + 1] ?? ''); i++; continue; }
    if (s[i] === sep) { parts.push(cur); cur = ''; continue; }
    cur += s[i];
  }
  parts.push(cur);
  return parts;
}

const unescape = (v) => v.replace(/\\([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
  .replace(/\\(.)/g, '$1');

export function opensslName(certPath, which = 'subject') {
  const out = execFileSync('openssl', ['x509', '-in', certPath, '-noout', `-${which}`, '-nameopt', 'RFC2253'],
    { encoding: 'utf8' }).trim();
  const dn = out.replace(/^(subject|issuer)\s*=\s*/, '');
  return splitUnescaped(dn, ',').reverse().map((rdn) => splitUnescaped(rdn, '+').map((av) => {
    const eq = av.indexOf('=');
    return { name: av.slice(0, eq), value: unescape(av.slice(eq + 1)) };
  }));
}
