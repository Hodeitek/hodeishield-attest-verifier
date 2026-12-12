# Decision record: hosting the in-browser verifier

- Status: Accepted. Deployed at <https://verify.hodeishield.com> since v1.6.1
  (see [Status](#status)).
- Date: 2026-10-14
- Scope: where an in-browser version of the verifier is published, who can
  publish it, and how a reader checks that the bytes they are served are the
  bytes we released.

## Context

The verifier is a script you run yourself. An in-browser page would let a reader
check an attestation without installing anything. That is only worth having if
the page is as checkable as the script: a verifier page that you cannot check
is a page you have to trust, which is the thing this repository exists to avoid.

## Decision

- **Where.** The page is published with GitHub Pages from this public
  repository, at `https://verify.hodeishield.com`, with HTTPS enforced. It is
  not published from the HodeiShield signing service or from the application
  at `app.hodeishield.com`. The page and the service that issues attestations
  do not share a host, a deployment or a credential.
- **When.** Deployments happen only from signed, published release tags (`v*`).
  Never from a push to a branch. The workflow is
  [`.github/workflows/pages.yml`](../../.github/workflows/pages.yml).
- **What.** The bytes served are the files inside one release asset,
  `verify-page-<tag>.tar.gz`. Nothing is built at deploy time.
- **How it is gated.** The `github-pages` environment accepts deployments only
  from tags `v*`. The workflow deploys only if the repository variable
  `PAGES_ENABLED` is `true`; until then it does nothing.

## How a deployment is made

1. A maintainer pushes a signed, annotated `v*` tag. `release.yml` tests, builds
   and signs the assets and creates a **draft** release.
2. A maintainer reviews and publishes the draft by hand.
3. Publishing triggers `pages.yml`. It checks that the tag is annotated and that
   GitHub reports its signature as verified, that the run is on that tag, and
   that the release is public.
4. It downloads `SHA256SUMS`, checks its Sigstore signature, then downloads
   every file listed there and checks each SHA-256 and each Sigstore signature.
   The signature identity is pinned to `release.yml` at that tag, with GitHub
   Actions as the issuer. This is the same check as
   [Verifying a release](../../README.md#verifying-a-release).
5. It unpacks `verify-page-<tag>.tar.gz`, refusing absolute paths, `..` in a
   path, and anything that is not a plain file or directory.
6. It uploads the unpacked files as the Pages artifact and deploys them. The
   bundle's SHA-256 is written to the job summary.

Only the deploy job has `pages: write` and `id-token: write`; the rest of the
workflow has `contents: read`. Every action is pinned by its full commit SHA.

## How to check what you are served

The release asset is the reference. To check that what `verify.hodeishield.com`
serves is what we released:

1. Download `verify-page-<tag>.tar.gz`, `SHA256SUMS`,
   `verify-page-<tag>.tar.gz.sigstore.json` and `SHA256SUMS.sigstore.json` from the
   [release](https://github.com/Hodeitek/hodeishield-attest-verifier/releases).
2. Compare the hash. It must match the line in `SHA256SUMS` and the hash in the
   release notes:

   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```

3. Verify the signature:

   ```bash
   cosign verify-blob --bundle verify-page-<tag>.tar.gz.sigstore.json \
     --certificate-identity "https://github.com/Hodeitek/hodeishield-attest-verifier/.github/workflows/release.yml@refs/tags/<tag>" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     verify-page-<tag>.tar.gz
   ```

   Also verify `SHA256SUMS` with its own bundle, as in the README, so the hash
   you compared is itself signed.
4. Unpack the archive and compare each file with what the site serves, for
   example `curl -s https://verify.hodeishield.com/index.html | sha256sum`
   against `sha256sum index.html`. The two must be equal. GitHub Pages serves
   the files; it does not serve the archive, so the comparison is file by file.
   The archive carries `MANIFEST.sha256`, the SHA-256 of every other file it
   holds in `sha256sum` format, so this check can cover every served file:
   run `sha256sum -c MANIFEST.sha256` in the unpacked folder, and compare each
   served file with its line. The manifest is inside the signed archive, so
   steps 2 and 3 also cover it. It lists `mldsa/mldsa_wasm.wasm` too: that file
   is the ML-DSA-65 module, and its SHA-256 is the one pinned in
   [`tools/mldsa-wasm/expected.sha256`](../../tools/mldsa-wasm/expected.sha256),
   so you can also rebuild it yourself
   ([`tools/mldsa-wasm`](../../tools/mldsa-wasm/README.md)) and compare. The
   page shows the SHA-256 of the module it is running under "Technical details".

If anything differs, do not use the page, and report it as described in
[SECURITY.md](../../SECURITY.md).

[`tests/live-page.sh`](../../tests/live-page.sh) runs these steps for the latest
release, daily and on every push and pull request (`live.yml`): it verifies
`SHA256SUMS` and the archive with cosign, checks the archive as `pages.yml` does
before it deploys, and compares every file `MANIFEST.sha256` lists, the manifest
itself and `/` with what the site serves. It cannot see a file the site serves
beyond those the manifest names: a static host cannot be listed.

## The offline copy

The same archive is a download on the release. Unpack it and open `index.html`
from your own disk: the page does not need the network to verify an
attestation, so you do not have to trust the web host at all. After step 2 and
3 above, the offline copy is exactly what was deployed. Prefer it when the
result matters. It works from disk in Chrome and Firefox (the page is made of
classic scripts, which browsers load from `file://`; module scripts and `fetch`
they do not, which is why the module also ships as a script,
`mldsa/mldsa_wasm.b64.js`).

## The domain

`verify.hodeishield.com` is on a domain that the GitHub organisation has
verified. A verified domain stops anyone else from claiming that name for their
own Pages site if the DNS record is ever left dangling (a subdomain takeover).
The custom domain is set in the repository's Pages settings. The file
[`web/CNAME`](../../web/CNAME) records the same name for readers of the
repository; with a deployment made by an Actions workflow it is informational,
and the setting is what counts.

## What this does and does not give you

- The page is published from this repository by a workflow whose every input is
  public: a signed tag, a signed release asset, a public workflow file.
- A reader can prove that the files served are the files in the release, and
  that the release was built by this repository's release workflow at that tag.
- It does **not** prove the page is correct. As with the script, read it. The
  page must pass all 162 cases of `tests/vectors/v1` and `v2` in headless Chrome and
  Firefox before a release containing it is drafted (see [Tests](#tests)).
- It does not protect a reader whose browser or network is already hostile:
  a page you load over the web can be replaced on the way. That is why the
  offline copy exists, and why the script remains the reference verifier.

## The page

`web/index.html`, `web/css/app.css` and `web/js/*.js`, plain HTML, CSS and
JavaScript. No framework, no runtime npm dependency, no CDN, no font or image
from another site, no analytics. The scripts are classic scripts, not ES modules,
so that the page also works when opened from disk. Every string the reader sees is
in `web/locales/*.js`; the only text in the markup is a `<noscript>` note.

The page uses the hodeishield.com visual identity and is dark only (there is no
light variant; a printed result is black on white). Its two fonts are bundled in
`web/fonts/`, Plus Jakarta Sans for text and JetBrains Mono for codes and hashes,
each a `.woff2` file with its SIL Open Font License text next to it; every
character of the six languages is in both fonts, and the system fonts take over if
a font cannot load. The header mark and the browser icon are
`web/brand/hodeishield-isotipo.svg`. The HodeiShield name and logo are trademarks
of Hodeitek S.L. and are not covered by the Apache License (see `NOTICE`). A result
shows its colour only on its border, its glyph and its word, and each result has a
glyph of its own shape, so colour is never the only signal.

What a reader does: adds the attestation and the issuer's key file (drag and drop,
the file picker, or pasted text), optionally fills in what they were told to
expect (organisation, issuer, challenge, oldest age accepted, key identifier) and
adds the withdrawal list and its key set, and presses one button. The oldest age
accepted is given in minutes (the script's `--max-age-seconds` takes seconds), and
each file may be at most 5,000,000 bytes (`MAX_BYTES` in `web/js/app.js`). The page shows
one of seven results, each with what it means and what to do next, a plain list of
what was looked at, and, behind a disclosure, the technical details: the reason
code, the exit code the script would give, every check in order, the SHA-256 of the
signed bytes and of the signature module.

| Result | Exit code of the script | Meaning |
|---|---|---|
| verified | 0 | genuine, unaltered, current |
| good | 0 (`--status-list`) | the same, and the signed withdrawal list does not include it |
| failed | 1 | a check did not hold |
| expired | 1 | genuine, but older than allowed or past `expiresAt` |
| revoked | 1 (`--status-list`) | withdrawn by the issuer |
| could not check | 2 | something stopped the check; not evidence against the document |
| unknown | 3 (`--status-list`) | the list could not be verified or does not settle the case |

Nothing the page is given is sent anywhere: it makes no network request at all (the
policy below forbids one), and it stores nothing in cookies or storage. The page
says that it is not a replacement for the script: the bash script remains the
reference verifier.

### What the page checks

The same as `scripts/attest/verify-attestation.sh`, in the same order and with the
same reason codes ([reason-codes.md](reason-codes.md)): the input and the closed
header set, `alg` and `typ`, the `kid` recomputed from the key bytes and bound to
the key set and to the signed body, key selection and `hs_retired_at`, the
canonical envelope of [section 4.4](attest-verification.md#44-the-canonical-encoding--what-the-signature-actually-covers),
the freshness window, the status list and its own key set, and the revocation rules
for the key and the subject. Only the ML-DSA-65 check itself is done by the
WebAssembly module built by `tools/mldsa-wasm/build.sh` (`aws-lc-rs`, a different
implementation from the issuer's); SHA-256 is in the page; the browser's own
WebCrypto is not used. At start-up the page asks the module three questions with
known answers (a genuine signature, the same with one bit flipped, the same on
another message) and gives no verdict if it answers any of them wrongly.

### What it does not do, and where it differs from the script

- **The key statement (`--anchor-file`) is not checked.** It needs Sigstore: the
  certificate chain, the transparency log and the TUF trust root, with cosign and
  the network. A page that never connects cannot do it. There is no input for it;
  the library answers "could not check" (exit 2, `anchor_unverified`) if one is
  asked for. The case `anchor-statement-older-than-verifier` of the vectors expects
  `anchor_statement_older`, the reason the script finds by reading the tag out of a
  verified certificate; the page gives `anchor_unverified` for it. Exit code and
  verdict agree. This is the one reason-code difference of the 162 cases, and
  `tests/web/args.js` names it. The differential test has one more: a control count
  written as `NaN` is `canonicalise_failed` in the script and `attestation_unparseable`
  in the page, both exit 2 (case `v2-nan-count`; the exit code still has to match).
- `--posture` (deprecated), `--json`, `--raw`, `--help` and `--version` are about a
  terminal and are not offered. `--now` is not offered in the page (the library
  takes it, and the tests use it).
- The page takes the attestation as the endpoint serves it, the equivalent of
  `--attestation`. There is no input for `--jws` with `--claims`, nor for
  `--pub-b64url` in place of a key set.
- One key identifier can be pinned, not several (`--expect-kid` repeated for a
  rotation overlap), and an empty challenge field means "no challenge given", not
  `--expect-nonce ''` (require none).
- `--check-kid`, `--check-subject`, `--check-generated-at` and `--min-seq` have no
  field: with a withdrawal list, the page applies it to the document's own kid,
  subject and `generatedAt`, as the script always does.
- The page never fetches a status list or a key set from a URL. The reader gives
  files. The link "Where to get the keys" is an ordinary link to the issuer's
  published key set.
- The checks found only in the page have codes of their own, not in
  `reason-codes.md`: `wasm_mldsa65_available` (pass), `engine_unavailable` (the
  module did not start, exit 2) and `internal_error` (anything unexpected, exit 2:
  the page never turns an exception into a pass).
- The page's JSON reader is the script's, not only a stricter one. It keeps the
  members in order and sees repeated ones (`JSON.parse` cannot). It refuses what
  Python's reader refuses (a byte order mark, text after the value, a raw control
  character, invalid UTF-8) and, as Python 3.11 and later does, an integer of more
  than 4,300 digits, with the reason code and exit code the script gives for that
  input (`attestation_unparseable`, `not_strict_json`, `status_unknown_not_strict_json`
  for the document, the key set, the status list and its key set). It is stricter
  than Python in two ways: `NaN` and `Infinity` are refused, and so is nesting deeper
  than 1,000 levels; both end in "could not check" or a refused document, never a
  pass.
- In `--status-list` mode the script reads the list with its own reader (`jsonq`),
  which refuses two more things: a string or member name holding an unpaired high
  surrogate escape (`\ud800`), and nesting that weighs more than 256 (an array or
  object costs 1, one that is the value of an object member costs 2, summed along
  the open containers). The list is then UNKNOWN (exit 3,
  `status_unknown_malformed_document`). The page makes the same two refusals.
- That reader also rewrites every number of the `statusList` with Python's `Decimal`
  (`7e0` becomes `7`, `0.7e1` becomes `7`, `70e-1` becomes `7.0`, `1e2` becomes
  `1E+2`) before the canonical encoder reads the list back with Python's `json`. So
  `"seq": 7e0` is the integer 7 for the script, and an integer written with an
  exponent that makes it 4,301 digits long (`1...1e0`) is refused when it is read
  back (exit 3, `status_unknown_encoding_failed`), even though its raw text is not a
  plain integer. The page makes the same rewrite (`JNum.pyText`) and applies the same
  integer test and the same limit. `tests/web/differential/cases.json` probes the
  boundaries (4,300 against 4,301 digits; `e0`, `E+0`, `e1`, `e-1`, a fraction, a
  negative number, a leading zero, the exponent limits of the decimal context).

## Browsers

Tested, in headless mode, in CI and by the release workflow: Google Chrome and
Firefox, from `http://127.0.0.1` and from disk (`file://`). Versions used for the
results in this document: Chrome 155 and Firefox 153 ESR, on Linux.

**Safari: not tested.** WebKit is not Safari, and no real Safari was available, so
the page says "Safari: not tested" and so does this document.

## Content-Security-Policy

`web/index.html` carries the policy as a `<meta>` tag:

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'
```

with `<meta name="referrer" content="no-referrer">`. No `'unsafe-inline'`, no
`'unsafe-eval'`, no origin. `'wasm-unsafe-eval'` is what lets the browser compile
the WebAssembly module and nothing else; there is no `eval`. There are no inline
scripts or styles and no inline event handlers (`tests/web/static.mjs` checks the
markup and the code, including that nothing calls `fetch`, `eval`, `localStorage`
or `crypto.subtle`). `connect-src 'none'` means the page cannot open a connection;
it does not need one, because the page does not fetch the issuer's key set or a
status list: the reader supplies them as files. `font-src 'self'` lets the
browser load the two bundled fonts from the page's own origin and from nowhere
else; `tests/web/static.mjs` also checks that the stylesheet loads no URL other
than those font files.

A `<meta>` policy cannot set `frame-ancestors` (browsers ignore it there), and
GitHub Pages does not let a site set response headers. So the page cannot forbid
being framed by another site. Framing does not give the other site access to the
files a reader adds (the page is on its own origin), but it could show the page
inside a misleading frame. The offline copy has no such issue.

## Languages

Spanish (the reference text), English (the fallback), German, French, Italian and
Basque, in plain language and with the vocabulary of the project's public site
(attestation, verification, evidence, supplier). The language follows the
browser's list (`navigator.languages`, primary subtag), can be forced with
`?lang=xx`, and can be changed with the selector, which shows each language in its
own name. The choice is kept in memory and in the address; there is no cookie. A
missing key is shown in English. `tests/web/locales.mjs` fails if a file has a
missing, extra or empty key, a value identical to English (outside the short list
in `tests/web/locales-allow.json`), or different `{placeholders}`. The Basque file is
marked `"_review": "pending native review"`: it has not been reviewed by a native
speaker.

## The bundle

`verify-page-<tag>.tar.gz` is made by `tools/verify-page/build.sh` from `web/` and
the files built by `tools/mldsa-wasm/build.sh` (nothing built is committed):

- `index.html` at the root, then `brand/` (the logo), `css/`, `fonts/` (the two
  fonts and their licence texts), `js/`, `locales/`, `CNAME`;
- `mldsa/mldsa_wasm.wasm` and `mldsa/mldsa_wasm.js`, as built, and
  `mldsa/mldsa_wasm.b64.js`, the same module bytes as base64 in a script;
- `MANIFEST.sha256`, the SHA-256 of every other file.

Sorted names, owner 0:0, modes 0644 and 0755, mtime from `SOURCE_DATE_EPOCH` (the
tagged commit's time), `gzip -n`; regular files and folders only.
`tests/web-bundle.sh` builds it twice, in other directories, with another umask,
and compares. `release.yml` builds it twice and refuses a release if the two
differ, lists it in `SHA256SUMS`, signs it with Sigstore like the other assets,
checks it as a reader would (names, the manifest, the module's hash), prints its
SHA-256 in the release notes, and drafts the release only after the web tests
passed.

The same inputs give the same bytes on the same toolchain; a different `gzip` or
`tar` build could in principle give other compressed bytes for the same tree. The
manifest inside the archive is independent of that.

## Tests

- `bash tests/web-vectors.sh [--wasm DIR] [--browsers chrome,firefox] [--keep]`: all 162 cases of `tests/vectors/v1` and `v2`, with
  the fixed time of each case (`--now`), in headless Chrome and Firefox, from
  `http://127.0.0.1` and from disk, on the page as the bundle ships it. Each case
  must give the verdict, exit code and reason code of the case (with the one
  documented exception above) and the canonical SHA-256 the case records. The
  runner also drives the page like a reader (file picker, paste, drop, the
  language selector, the check button) and reads `data-verdict`, `data-exit` and
  `data-reason` from the page, never its text. In Firefox from disk the browser
  gives every file its own origin, so the frame cannot be inspected: the vectors
  run on the page's scripts and module loaded from disk, and a screenshot of the
  real `index.html` confirms that it starts under its policy.
- `bash tests/web-differential.sh [--wasm DIR]`: the page's logic and the real script
  on the same arguments, which must agree on exit code, verdict and reason code, for
  inputs the 162 vectors do not cover (`tests/web/differential/cases.json`; the
  fixtures are signed with the test-only keys of the vectors). It needs what the
  script needs, so CI runs it in the Debian container. It fails if the case list is
  shorter than the committed minimum, if the script's own process exit status differs
  from the exit code it reports, and if the script stops giving the result recorded in
  `cases.json`; the browser runner then runs the same cases through the page in Chrome
  and Firefox and compares them with those recorded results.
- `bash tools/verify-page/check.sh PAGE_DIR`: the manifest matches and lists every
  file, the module is the one pinned in `tools/mldsa-wasm/expected.sha256`, and
  `mldsa/mldsa_wasm.b64.js`, the file the page actually runs, is byte for byte what
  `tools/verify-page/b64js.sh` makes from that pinned module (so nothing can be
  appended to that file, even with the manifest made again).
  `tests/web-bundle.sh` proves that a tampered copy fails. `tests/web-vectors.sh` and
  `release.yml` run it. It checks the module file only: a copy whose other files
  were changed (another script tag in `index.html`, code appended to `js/`) passes
  it once the manifest is made again. What proves a served or downloaded copy is
  the comparison with the signed release archive, described in "How to check what
  you are served"; the release builds that archive from `web/` at the tag.
- The browser page checks also cover a result going stale (changing any file or
  option takes a shown result off the page) and the display of control and
  direction characters in signed or supplied text (shown as "?").
- `bash tests/web-static.sh`: the policy and the code, the bundled fonts and logo,
  and the six languages.
- `bash tests/web-bundle.sh [WASM_DIR]`: the bundle (without `WASM_DIR`, stand-in
  files take the place of the module).
- CI (`ci.yml`, on pushes to and pull requests against `dev` and `main`) runs them
  in the jobs `wasm-build`, `web-static` (which also runs `tests/web-bundle.sh`),
  `web-vectors` and `web-differential`.

Result, 2026-10-14, Chrome 155.0.8059.39 and Firefox 153.4.0esr on Linux, with the
module of `tools/mldsa-wasm` (`mldsa_wasm.wasm` SHA-256 `4a3c6a43...87da`): 136 of
136 cases, from http and from disk, in both browsers.

## Enabling the deployment (one time)

A repository administrator does this once, and only after the page passes all
136 vectors and the release workflow builds the archive. The order matters. It
was done before v1.6.1 was published.

1. Verify `hodeishield.com` for the GitHub organisation (organisation settings,
   Pages, Verified domains; a DNS TXT record). This step has no API.
2. Enable Pages with GitHub Actions as the source:

   ```bash
   gh api -X POST repos/Hodeitek/hodeishield-attest-verifier/pages -f build_type=workflow
   ```

3. Allow deployments to the `github-pages` environment from `v*` tags only, then
   delete any branch policy that Pages created by default:

   ```bash
   gh api -X PUT repos/Hodeitek/hodeishield-attest-verifier/environments/github-pages \
     --input - <<< '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
   gh api -X POST repos/Hodeitek/hodeishield-attest-verifier/environments/github-pages/deployment-branch-policies \
     -f name='v*' -f type=tag
   ```

4. Point `verify.hodeishield.com` at GitHub Pages (a DNS CNAME to
   `hodeitek.github.io`, not proxied), then set the custom domain:

   ```bash
   gh api -X PUT repos/Hodeitek/hodeishield-attest-verifier/pages -f cname=verify.hodeishield.com
   ```

5. Once GitHub has issued the certificate, enforce HTTPS:

   ```bash
   gh api -X PUT repos/Hodeitek/hodeishield-attest-verifier/pages -F https_enforced=true
   ```

6. Last, open the gate:

   ```bash
   gh variable set PAGES_ENABLED --body true --repo Hodeitek/hodeishield-attest-verifier
   ```

A manual re-deployment (`workflow_dispatch`) must run on the tag it deploys, so
it works only for tags that already contain `.github/workflows/pages.yml`.

## Status

Deployed. Since v1.6.1 (published 2026-10-15), <https://verify.hodeishield.com>
serves the files of the signed release asset `verify-page-v1.6.1.tar.gz`
(SHA-256 `765bddda50431e137226627c1a18b7ad9e7c7f387ba9bf9241fb1bbf2309723f`),
deployed by `pages.yml` from the signed tag. After the deployment, each of the 21
files listed in the bundle's `MANIFEST.sha256` was fetched from the site and had
the SHA-256 the manifest gives, and the served `MANIFEST.sha256` is the bundle's
own ([#25](https://github.com/Hodeitek/hodeishield-attest-verifier/issues/25)).
Each later release is deployed the same way when it is published; to check what
you are served, see [How to check what you are served](#how-to-check-what-you-are-served).

The page's version is the script's `VERIFIER_VERSION`; `tests/web/static.mjs` fails
if the two differ.
