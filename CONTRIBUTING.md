# Contributing

Thank you for testing the playground. Reports, test vectors and fixes are all
welcome.

## Licence: inbound = outbound

This repository is licensed under [Apache-2.0](LICENSE). Under section 5 of that
licence, anything you submit for inclusion is contributed under the same
Apache-2.0 terms, with no additional conditions. There is no contributor licence
agreement beyond the sign-off below. A contribution that states other terms
can't be accepted.

## Sign-off (DCO)

Every commit must carry a sign-off certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that
you wrote the change, or otherwise have the right to submit it under the
repository's licence.

```
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds the line for you. A pull request with an unsigned commit
can't be merged until the commit is signed off.

## What is accepted

- **Test vectors are welcome.** A vector cites the section of
  draft-tonyai-a2a-trust-04 it tests, and states the expected verdict and, for a
  refusal, its error code. It uses only `.invalid` names and throwaway keys, like
  the vectors in [`docs/draft/vectors/`](docs/draft/vectors/) (described in
  Appendix A of the draft).
- **Changes to the validator code** are accepted only after the maintainer's
  review. Open an issue first, so the change can be discussed against the
  draft's text.
- **Reports** (an issue) are always welcome: what you ran, what you expected,
  what you observed, and the section of the draft it concerns.

## Before you open a pull request

```
corepack enable
pnpm install --frozen-lockfile
pnpm test:all
```

Use Node 24 (`.node-version` pins 24.22.3) and pnpm, not the npm client: the
pinned dependency overrides live in `pnpm-workspace.yaml`, which the npm client
does not read. `package.json` pins the pnpm version, and `corepack enable` makes
`pnpm` run that version. Node 24 ships Corepack; on Node 25 and later, install it
first ([Corepack's instructions](https://github.com/nodejs/corepack#readme)).

The round-trip checks also need Python with `scripts/requirements.txt`
installed, and OpenSSL 3.5 or later (tested with 4.1.0; the fixture script
refuses anything older); the browser checks need Google Chrome (or a Chrome or
Chromium binary named by `A2A_CHROME_PATH`). Without one, `pnpm test:all` fails
with `browser checks NOT RUN`; it never passes without them. The README's
"Tested with" table lists the exact versions.

The suite must pass. A fix comes with a test that fails before it and passes
after.
