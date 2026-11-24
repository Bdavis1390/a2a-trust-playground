/**
 * Row 12 — an agent's private key.
 *
 *   §19.11: "An implementation SHOULD hold agent private keys in storage from
 *   which they cannot be exported. The private key belongs to the agent's
 *   runtime: it is never placed in a language model's context or made
 *   reachable through a tool the model can call."
 *
 *   §9.4: "the private key for it stays with the party that generated it and
 *   is never delivered with the certificate."
 *
 * The page has no language model. Its agents' keys are non-extractable
 * CryptoKeys held in the page's memory beside their certificates; the
 * document carries certificates only. The CA's and the signers' keys are not
 * agent keys, and the page hands those over on purpose.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry, newAgentId, generateAgentKeyPair } from '../src/mint.js';
import { buildDefaultDocument, templateFor } from '../src/defaults.js';
import { heldAgentKey } from '../src/keystore.js';
import { childOf, parentOf, reissueThroughRegistry, issueRaw } from '../src/scenarios.js';

const notExportable = async (key) => {
  for (const format of ['pkcs8', 'jwk']) {
    await expect(crypto.subtle.exportKey(format, key)).rejects.toThrow();
  }
};

describe('§19.11 — agent private keys cannot be exported', () => {
  it('the agent key pair the page generates is non-extractable', async () => {
    const keys = await generateAgentKeyPair();
    expect(keys.privateKey.extractable).toBe(false);
    await notExportable(keys.privateKey);
  });
  it('the Registry issues an agent certificate and returns no private key material', async () => {
    const registry = await Registry.create();
    const issued = await registry.issue(await registry.attest(templateFor({ subject: newAgentId(), scopes: ['read:events'] })));
    expect(issued).not.toHaveProperty('key_pem');
    await notExportable(issued.privateKey);
  });
});

describe('§9.4 — the private key is never delivered with the certificate', () => {
  let d;
  beforeAll(async () => { d = await buildDefaultDocument(); }, 30_000);
  it('the document\'s agent nodes carry their certificates and no private key', () => {
    for (const node of d.chain.filter((n) => n.role === 'agent')) {
      expect(node.cert_pem).toMatch(/BEGIN CERTIFICATE/);
      expect(node).not.toHaveProperty('key_pem');
    }
  });
  it('the page holds each agent\'s key beside its certificate, non-extractable', async () => {
    for (const node of [parentOf(d), childOf(d)]) {
      const key = heldAgentKey(node.cert_pem);
      expect(key).not.toBeNull();
      await notExportable(key);
    }
  });
  it('a re-issued agent\'s new key is held, never written into the document', async () => {
    const copy = structuredClone(d);
    await reissueThroughRegistry(copy, childOf(copy), {});
    expect(childOf(copy)).not.toHaveProperty('key_pem');
    expect(heldAgentKey(childOf(copy).cert_pem)).not.toBeNull();
    await issueRaw(copy, parentOf(copy), {});
    expect(parentOf(copy)).not.toHaveProperty('key_pem');
    await notExportable(heldAgentKey(parentOf(copy).cert_pem));
  });
  it('a certificate the page did not issue has no key held for it', () => {
    expect(heldAgentKey('not a certificate')).toBeNull();
  });
  it('the CA\'s and the signers\' keys are not agent keys: still handed over, on purpose', () => {
    expect(d.chain[0].key_pem).toMatch(/BEGIN PRIVATE KEY/);
    expect(d.authorities.owner.key_pem).toMatch(/BEGIN PRIVATE KEY/);
  });
});
