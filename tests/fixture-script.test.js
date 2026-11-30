/**
 * The OpenSSL fixture script runs on GNU and BSD systems alike, and refuses an
 * unsupported OpenSSL before it touches anything. Reported from a Linux run
 * (GNU sed, OpenSSL 3.0.2) on 2026-11-30.
 *
 * Each case runs a COPY of the script in a temporary directory, so a failure
 * here can never delete the fixtures other test files are reading.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, copyFileSync, writeFileSync, chmodSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT = fileURLToPath(new URL('../scripts/gen-cert-fixtures.sh', import.meta.url));
let dir;

/** An `openssl` on PATH that answers `version` with this line, or fails. */
function fakeOpenssl(name, versionLine) {
  const bin = join(dir, `bin-${name}`);
  mkdirSync(bin);
  const body = versionLine === null ? 'exit 127\n' : `echo "${versionLine}"\n`;
  writeFileSync(join(bin, 'openssl'), `#!/bin/sh\n${body}`);
  chmodSync(join(bin, 'openssl'), 0o755);
  return bin;
}

function runWith(bin) {
  return spawnSync('sh', [join(dir, 'scripts', 'gen-cert-fixtures.sh')], {
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, encoding: 'utf8', timeout: 20_000,
  });
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'a2a-fixture-script-'));
  mkdirSync(join(dir, 'scripts'));
  copyFileSync(SCRIPT, join(dir, 'scripts', 'gen-cert-fixtures.sh'));
  // A fixture that must survive a refusal: the check runs before the wipe.
  mkdirSync(join(dir, 'tests', 'fixtures', 'certs'), { recursive: true });
  writeFileSync(join(dir, 'tests', 'fixtures', 'certs', 'keep.me'), 'x');
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('the fixture script requires a supported OpenSSL, and fails closed', () => {
  for (const [name, line] of [
    ['openssl-3.0', 'OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)'],
    ['openssl-3.4', 'OpenSSL 3.4.1 11 Feb 2025'],
    ['libressl', 'LibreSSL 3.3.6'],
    ['broken', null],
  ]) {
    it(`refuses ${line ?? 'an openssl that does not run'}, before touching the fixtures`, () => {
      const r = runWith(fakeOpenssl(name, line));
      expect(r.status).toBe(1);
      expect(r.stderr).toMatch(/OpenSSL 3\.5\+ required, found: /);
      expect(r.stderr).toContain(line ?? 'no openssl on PATH');
      expect(existsSync(join(dir, 'tests', 'fixtures', 'certs', 'keep.me'))).toBe(true);
    });
  }
});

describe('the fixture script is portable', () => {
  it('edits its configs without `sed -i`, whose syntax differs between GNU and BSD sed', () => {
    const src = readFileSync(SCRIPT, 'utf8').split('\n').filter((l) => !l.trimStart().startsWith('#')).join('\n');
    expect(src).not.toMatch(/sed\s+-i/);
  });
});
