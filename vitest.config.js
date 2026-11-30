import { defineConfig } from 'vitest/config';

// A pinned config, not a convenience: this repo sits under ~/dev, which is
// also the parent directory of every other project on disk, and some of
// THOSE carry their own vitest.config.* at ~/dev itself. Vitest's config
// resolution walks UP from the working directory and stops at the first
// config file it finds — without one HERE, a `vitest run` from this repo
// silently picks up a sibling project's config and its unrelated `include`
// pattern, reporting "no test files found" against a suite that is very
// much present. Scoping discovery explicitly is what makes this repo's test
// run immune to whatever exists two directories up.
export default defineConfig({
  test: {
    include: ['tests/**/*.test.js'],
    // Sized for slower hosts, once, for every file. The crypto-heavy tests
    // (key generation, RSA-3072 above all, whose time has a long random tail)
    // hit vitest's 5 s default on an outside Linux run (2026-11-30). The
    // slowest test here takes 0.3 s; 30 s leaves about a hundredfold margin
    // and still fails a real hang. Hooks get 60 s; the few that need more
    // (building every vector) say so where they are declared.
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
