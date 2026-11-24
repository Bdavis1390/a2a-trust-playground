/**
 * §19.2 — "The Registry is the relying party for a spawn request. It MUST
 * record the nonce when the request carrying it is received ... and MUST
 * refuse a later request carrying the same nonce whatever became of the
 * first." The nonce and timestamp "of every request, accepted or refused, are
 * recorded in the audit log entry of Section 10.4."
 *
 * A Registry the page rebuilds from a document reads those records back, so
 * it does not forget a nonce its own log shows it saw.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { Registry, newAgentId } from '../src/mint.js';
import { buildDefaultDocument } from '../src/defaults.js';
import { childOf, parentOf, templateOf, spawnOf } from '../src/scenarios.js';

describe('§19.2 — a rebuilt Registry still refuses a nonce it has seen', () => {
  let d, now;
  beforeAll(async () => { now = new Date(); d = await buildDefaultDocument({ now }); }, 30_000);

  it('a nonce recorded in the document\'s audit log is refused, whatever became of the first request', async () => {
    const registry = await Registry.fromDocument(structuredClone(d), { now });
    const nonce = spawnOf(childOf(d)).spawn_nonce;
    expect(d.audit.chain.some((e) => e.spawn_nonce === nonce)).toBe(true);
    const attested = await registry.attest({ ...templateOf(childOf(d)), subject: newAgentId() });
    await expect(registry.spawn({ attested, parent: templateOf(parentOf(d)), nonce, now }))
      .rejects.toMatchObject({ code: 'ERR_NONCE_REUSED' });
  });
  it('a fresh nonce is not refused for that reason', async () => {
    const registry = await Registry.fromDocument(structuredClone(d), { now });
    const attested = await registry.attest({ ...templateOf(childOf(d)), subject: newAgentId() });
    const e = await registry.spawn({ attested, parent: templateOf(parentOf(d)), now }).catch((x) => x);
    expect(e?.code).not.toBe('ERR_NONCE_REUSED');
  });
});
