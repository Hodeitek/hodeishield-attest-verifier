# Changelog

Changes to the verifier and its published material, newest first. Each release
page on GitHub has the full notes, the script's sha256 and the signature
bundles; see [Verifying a release](README.md#verifying-a-release).

## Compatibility

Releases up to v1.6.2 verify `attest.attestation.v1` documents and
`attest.statuslist.v1` status lists, and no other format version. From v1.7.0
`attest.attestation.v2` is read as well; version 2 documents will not be issued
before 2027-03-12. A change to
either format that older verifiers cannot read is announced at least 90 days
before it takes effect. Each major version gets security fixes for five years,
as [SECURITY.md](SECURITY.md#supported-versions) says.

## v1.7.0 - 2026-12-12

`verify-attestation.sh` changes. sha256
`dbdfa2a752ca823e63f871ab0cdeedd2978f6f00b0c4413a01172f422261b765`.

### Added
- `attest.attestation.v2` attestations, nesting an `attest.posture.v2` posture.
  Version 2 is version 1 plus three signed counts at the end of the posture:
  `controlsPublished`, `controlsMeasured` (read by an automated check recently,
  whatever the reading found) and `controlsDeclared` (described by the
  organisation without such a reading). Each is an integer from 0 to 4096. The
  encoding is in §4.4.3 of the verification guide.
- Two new reason codes: `control_counts_valid`, and `control_counts_mismatch`
  (exit 1) for a version 2 document whose measured and declared counts do not
  add up to the published count. A `gated` version 2 posture must carry three
  zero counts, or it is a `redaction_violation`.
- The page shows the three counts of a verified version 2 document, as plain
  numbers in all six languages, never as a ratio or a score.
- `tests/vectors/v2/`: 26 cases for version 2 (valid documents, every pairing
  of versions, broken and out-of-range counts, the 4096 limit, an unknown
  version, and a version 1 document signed as such then relabelled version 2
  with counts added). Every runner, shell and browser, runs both sets.
  `tests/vectors/v1/` is unchanged.
- `tests/web-differential.sh` also compares version 2 inputs between the script
  and the page, with the exact exit code and reason code: a count of `-0`, a
  duplicated count member (signed value first, then last), an attached payload
  whose domain separator disagrees with the version member, a version 1 document
  relabelled version 2, and a `NaN` count (a documented reason-code difference,
  both exit 2).

### Changed
- The pairing of versions is strict: a v2 envelope over a v1 posture, a v1
  envelope over a v2 posture and any unknown version are refused before any
  signature work, with exit 2 for claims and exit 1 for an attached payload.
- `docs/security/reason-codes.md` now says what the code does for an unknown
  `docVersion`: the canonical encoder refuses it, so the run ends as
  `canonicalise_failed`, exit 2. `unsupported_version` (exit 1) stays as a
  defence-in-depth check that a document cannot reach today.

### Notice
- Version 2 documents will not be issued before 2027-03-12, 90 days after this
  release. A verifier older than v1.7.0 stops on one with exit 2, never with a
  pass.

## v1.6.2 - 2026-10-15

`verify-attestation.sh` changes. sha256
`0f42748b168242730a05f356040b0f1326722970bb8f5d2097c47661a8f46c3f`.

The script changes only in `VERIFIER_VERSION` (1.6.2). The page checks exactly
what it checked before and gives the same verdicts and reason codes; what
changes is how it looks.

### Changed
- The in-browser page now uses the hodeishield.com visual identity: a dark page
  only (no light variant; printing a result still gives black on white), the
  HodeiShield logo and wordmark in the header and as the browser icon, and the
  site's fonts, Plus Jakarta Sans for text and JetBrains Mono for codes and
  hashes. The fonts are bundled with the page under the SIL Open Font License
  (`web/fonts/`, with their licence texts); nothing is fetched from another
  site. A result keeps its word and its glyph, and its colour now appears only
  on the border, the glyph and the word.
- The page's Content-Security-Policy gains `font-src 'self'`, so the browser
  may load the bundled fonts from the page's own origin. Nothing else in the
  policy changes.
- `NOTICE` states that the HodeiShield name and logo are trademarks of
  Hodeitek S.L. and are not covered by the Apache License.

## v1.6.1 - 2026-10-14

`verify-attestation.sh` changes. sha256
`6ee68950b4c715359c8b1af33f37dc4ccc5acd034a9be8890457867f1c2b6b09`.

v1.6.0 was tagged but never released. Before it signs anything, the release
job checks the page bundle as a reader would, and its first check read the
archive's listing through a pipe into `grep -q`. Under `pipefail` that pipeline
fails when grep stops reading early, so the job refused a good bundle, and
nothing was signed or published. v1.6.1 is v1.6.0 with those checks fixed. The
script differs from v1.6.0's in `VERIFIER_VERSION` and in how it asks OpenSSL
for ML-DSA-65 (below). Everything listed under v1.6.0 below is released for the
first time in v1.6.1.

### Fixed
- The release job's bundle checks read `tar` listings through `| grep -q` under
  `pipefail`. The first one refused the good v1.6.0 bundle; the other two (a
  name that is absolute or holds `..`, an entry that is not a plain file or a
  folder) could pass a bad bundle when grep found a match early. The checks are
  now `tools/verify-page/reader-check.sh`, which reads the listings from files,
  and `tests/web-bundle.sh` proves that each refusal fires on its own case and
  that a good bundle passes.
- `verify-attestation.sh` asked OpenSSL whether it offers ML-DSA-65 with
  `openssl list -signature-algorithms | grep -q` under `pipefail`. When the list
  took more than one write and grep stopped reading early, the pipeline could
  fail, and the script would report `openssl_mldsa65_missing` (exit 2) on an
  OpenSSL that has ML-DSA-65. It now reads the whole list first. This never
  accepted anything: the failure was always "could not check".
- The same pattern is gone from the tests and the CI checks (`tests/run.sh`,
  `tests/image-assets.sh`, `tests/container.sh`, `tests/web-bundle.sh`,
  `ci.yml`, `attribution.yml`).

## v1.6.0 - 2026-10-14

Tagged, not released: see v1.6.1. The tag's `verify-attestation.sh` (sha256
`3079d8a1cb706826e17a16d8f0f9e6e7e8cf57756c19c4acf1f397973e196602`) was never
signed or published.

The verifier gains an in-browser page, published with the release as a signed
bundle (`verify-page-<tag>.tar.gz`) that also works offline.
`verify-attestation.sh` is 1.6.0 and its checks change in the places listed under
Fixed.

### Added
- The in-browser verifier page, [`web/`](web/): the same checks as the script,
  in plain JavaScript (classic scripts, so it also works opened from disk), with
  no framework, no runtime dependency and no network request. The signature is
  checked by the reproducible WebAssembly build of `aws-lc-rs`
  ([`tools/mldsa-wasm`](tools/mldsa-wasm/README.md)), never by the browser's own
  WebCrypto; the module is asked three known questions at start-up and the page
  gives no verdict if it answers wrongly. It gives the verdicts of the script
  (verified, failed, could not check, expired, revoked, unknown) with the reason
  codes of `docs/security/reason-codes.md`, a result a non-technical reader can
  act on, and the technical details behind a disclosure. Six interface languages
  (Spanish, English, German, French, Italian, Basque; the Basque text awaits
  native review), light and dark, keyboard and screen-reader support. A strict
  Content-Security-Policy (`default-src 'none'`, scripts from the page itself and
  `'wasm-unsafe-eval'` only). It cannot check a signed key statement
  (`--anchor-file`), which needs Sigstore. Safari is not tested. See
  [docs/security/browser-verifier.md](docs/security/browser-verifier.md)
  (Refs #25).
- `tests/web-vectors.sh`: all 136 cases of `tests/vectors/v1` on the page as it
  ships, in headless Google Chrome and Firefox, from http and from disk, with the
  verdict, exit code and reason code of each case (one reason code differs by
  design and is named); `tests/web-static.sh` (the policy, the code and the six
  languages) and `tests/web-bundle.sh` (the bundle is reproducible). CI runs them
  on every pull request (`wasm-build`, `web-static`, `web-vectors`).
- `release.yml` builds `verify-page-<tag>.tar.gz` from `web/` and the module built
  by `tools/mldsa-wasm/build.sh` (sorted names, owner 0:0, fixed modes, mtime of
  the tagged commit, `gzip -n`, a SHA-256 manifest inside), lists it in
  `SHA256SUMS`, signs it with Sigstore, checks it as a reader would and prints its
  SHA-256 in the release notes. The draft needs the web tests to pass first. The
  page is not served anywhere until the deployment described in
  `docs/security/browser-verifier.md` is enabled.
- `tools/mldsa-wasm/expected.sha256` pins the bytes of the module; the CI and
  release builds fail if a build gives other bytes, and `tools/verify-page/check.sh`
  also checks that `mldsa_wasm.b64.js`, the file the page runs, is byte for byte what
  the pinned module makes.
- `tests/web-differential.sh`: the page's logic and the real script must agree on
  exit code, verdict and reason code on inputs the 136 vectors do not cover (a
  duplicate member nested in the protected header, an integer of more than 4,300
  digits, the refusals of the script's status-list reader).

### Changed
- `VERIFIER_VERSION` is 1.6.0 (the page carries the same number).
- The differences between the script and its documentation, found while porting
  the page, are fixed in the script and in the page (see Fixed).

### Fixed
- Base64url is strict. A JWS segment, a public key `pub` and a status-list segment
  are checked against the alphabet `A-Z a-z 0-9 - _` before they are decoded: no
  padding, no `+` or `/`, no spaces, a length that is not 1 modulo 4, and no bits
  left over in the last character (what is decoded must encode back to the
  input). A fault is "could not check" (exit 2, or 3 for a status list) under the
  reason code of its segment: `header_not_base64url`, `signature_not_base64url`,
  `public_key_not_base64url` and the `status_unknown_..._not_base64url` codes.
  Before, only a length of 1 modulo 4 had that code: a stray character decoded to
  nothing or to part of the text and the run ended later under another reason
  (`signature_invalid`, `unknown_kid`, a header that is not JSON), and a key
  written with bits left over in its last character was read as the same key. The
  page does the same (#104).
- A public key that is not 1952 bytes stops the run at once with
  `public_key_size_invalid`, exit 2 (could not check: the key material is broken,
  which is no evidence about the document). `docs/security/reason-codes.md` listed
  it as exit 1; the documented exit code is corrected to the behaviour. The script
  used to record the size and carry on until OpenSSL refused the key, so a key
  that was too short already ended in exit 2, as `public_key_rejected`; the exit
  code is the same and the reason is now the exact one. A key one byte too long,
  which OpenSSL loaded, ended in exit 1 and now ends in exit 2 as well. A status
  key of the wrong size was already `status_unknown_public_key_size` (exit 3).
  The page does the same (#105).
- `alg`, `typ` and `kid` of the attestation's protected header are read with the
  JSON parse that checks the member set, and not with a `sed` pattern. A JSON
  escape is decoded (`"ML\u002dDSA-65"` is `ML-DSA-65`; a member name written
  with an escape is that member); a value that is not a string, or holds an
  unpaired surrogate, reads as empty and fails its check. A signed header whose
  `alg` was written with an escape used to fail `header_alg_invalid`. A header
  that is not JSON (invalid UTF-8, a `NaN`) has no `kid` to look a key up by, so
  with a key set the run ends in `unknown_kid` (exit 2) where the pattern could
  still find one; so does a header nested more than 64 containers deep, a limit
  written into the script (the reader's own limit depends on the Python in use) and
  shared with the page. A header whose member name, colon and value sit on separate
  lines now verifies, where the line-by-line pattern missed it. The status list's
  header, already read as JSON, now takes only strings too. The page does the same
  (#106).

## v1.5.0 - 2026-10-13

`verify-attestation.sh` changes. sha256
`4e9360ae341cab2a5e1a1bebbd7262385a99bf7bcf116cbd909ee9195d721ba5`.

### Added
- Each release now publishes `verify-attestation.sh.spdx.json`, an SPDX 2.3 JSON
  SBOM of the script: name, version, sha256, licence (Apache-2.0) and supplier,
  and its runtime requirements (bash 4, OpenSSL 3.5, python3 3.7, and optionally
  curl and cosign 3.1.3) as the README states them. Only the container image
  had one. The SBOM is listed in `SHA256SUMS`, so it is covered by the same
  keyless signature, and has its own bundle; the release now has eight files. It
  is generated by `.github/scripts/generate-sbom.sh`, dated from the tagged
  commit, so the same tag gives the same bytes (Closes #78).
- The live check also runs the signed image: for the latest release (from
  v1.4.2, the first with an image) it takes the digest of
  `ghcr.io/hodeitek/hodeishield-attest-verifier:TAG`, verifies the signature
  and the SBOM attestation as README.md tells a reader to, and runs the
  production example in the image, by digest only, with the same verdicts as
  the script. It skips, with a warning, for a release without an image and
  during an outage; an image that is missing or private for a release that has
  one fails (Closes #22).
- [`tools/mldsa-vectors`](tools/mldsa-vectors/README.md), a small Rust harness
  that runs the ML-DSA-65 verify primitive of `aws-lc-rs` 1.18.1 over
  `tests/vectors/v1` and checks it reaches the same signature verdict as the
  script (47 cases checked, 0 disagree, 71 skipped because the manifest states
  no signature verdict). A new CI workflow runs it when the harness, the
  vectors or the script change. It is not the Rust port and does not change the script
  ([docs/security/rust-mldsa-evaluation.md](docs/security/rust-mldsa-evaluation.md);
  Refs #30).

### Fixed
- The image job's last step, and the README command for checking the image's
  SBOM, ran `gh attestation verify` without `--predicate-type`, so `gh` asked
  for SLSA provenance, which the image does not carry, and got HTTP 404. The
  v1.4.2 image was built, pushed, signed and attested; only that step failed.
  Both now pass `--predicate-type https://spdx.dev/Document/v2.3`.
- The release job ran the test suite with its own package list, which no pull
  request runs, so a test needing a package only the pull request job had
  passed on every pull request and failed first on the tag (v1.4.1 and curl).
  Both jobs now install from one list, `.github/scripts/install-test-deps.sh`,
  and `tests/test-deps-parity.sh`, run on every pull request, fails if either
  job installs packages of its own, the release job lacks one that the pull
  request job has, or the two run in different containers. The release job now
  also makes the Latin-1 locale and requires it, as the pull request job does,
  so the locale tests run before a release is signed instead of being skipped
  (Closes #84).

### Changed
- Input size limits, so that no document can keep a parser busy: at most
  2,000,000 bytes of the status list (`--status`, a file or a URL), 1,000,000 of
  the status key set and 4,096 of a decoded protected header (a real header is
  about 100 bytes, the live list under 6,000 bytes and the key set under 3,000;
  a revoked subject takes about 170 bytes in a list, so the limit holds some
  11,800 of them). Padding the list with members the signature does not cover,
  up to the limit, takes about 10 seconds and 0.9 GB; at the old download limit
  of 5,000,000 bytes it took 24 seconds and 2.2 GB. Over the limit the input is
  not read: UNKNOWN (exit 3) with the new reason codes
  `status_unknown_document_too_large`, `status_unknown_keys_too_large` and
  `status_unknown_header_too_large` for the status list, its key set and its
  header, and, for the attestation's own header, a failed check (exit 1,
  `header_too_large`; only its first 4,096 bytes are parsed, and the kid is
  still found wherever it lies). That header was
  already a failed check (exit 1, `header_not_allowed`, for the member beyond
  alg, kid and typ that made it large): the exit is the same and the reason now
  reported first is `header_too_large`. The limits are fixed in the script.
  What changes for a download: its limit was 5,000,000 bytes for both documents
  and is now 2,000,000 for the list and 1,000,000 for the key set, and a body over
  the limit gives that UNKNOWN instead of a failed fetch (exit 2). A local list
  or key set over its limit is UNKNOWN where it used to be read.
- The status list is read with fewer passes: the scalar fields and every kid
  and subject asked for (`--check-kid`, `--check-subject`) are read in one pass
  each, `list.json` is written compact, and a list padded with 2,000,000 bytes
  that the signature does not cover now takes about 10 seconds, where it took up to three minutes and four
  gigabytes (Closes #80).
- A `~/.curlrc` that turns on `compressed` (or `location`) no longer affects a
  fetch of `--status` or `--status-keys`: the script passes `--no-compressed` and
  `--no-location` after it, so a few kilobytes of gzip cannot become a file of any
  size past `--max-filesize`. The rest of the user's curl settings, a proxy for
  one, still apply to a URL that is not loopback.
- `--status-list` no longer needs `jq`: python3, which the script already
  needs, reads the status list and its header. It reads them as `jq` did (including its
  limit on nesting, 256 levels), so no
  verdict, reason code or message changes for any document in the test suite or
  the published vectors. The `jq_missing` reason code is retired (it stays in
  docs/security/reason-codes.md, never emitted, and is not reused), and the
  `tools_present` check now reads "python3 present". The README, the container image and the CI jobs no longer
  list or install `jq`, and the test suite runs with no `jq` on the PATH (a CI
  job checks that). The one visible difference: with `--raw`, the posture is
  always printed indented, where it was printed as received on a machine
  without `jq`; and the usage text no longer tells you to run `jq` to split a
  document by hand (Closes #18).
- `verify-attestation.sh` had no licence header, and the script is the file
  people download on its own, without `LICENSE` and `NOTICE`. It now starts, after
  the shebang, with the two lines the other files carry:
  `SPDX-License-Identifier: Apache-2.0` and `Copyright 2026 Hodeitek S.L.`. Two
  lines were added at the top, so the script's sha256 changes; the sha256 of the
  next release is the one in its section, as for every release. A new check,
  `tests/spdx-headers.sh`, fails if a tracked shell script, workflow or
  Dockerfile lacks the header (Closes #79).
- `SECURITY.md` now states the support period: each major version gets security
  fixes for five years from the release of its first version (1.x until
  2031-09-29), in a new release of that major version. It gives the
  end-of-support date of each major version in a table, says that an
  end-of-support notice is published twelve months before, and that a release
  that ends support for an older major version says so in its release notes. The
  README links the section, and the text that said only the latest release is
  supported now says what the section says
  ([#77](https://github.com/Hodeitek/hodeishield-attest-verifier/issues/77)).
- `SECURITY.md` now states how a report is handled: acknowledgement within 3
  business days, a first assessment within 10 business days, a status update at
  least every 14 days, and fix targets by severity (critical 7 days, high 30,
  medium 90, low the next release). It states the disclosure process: a GitHub
  security advisory published with the fixed release, a CVE requested through
  GitHub when it applies, an embargo of at most 90 days from the report, an
  earlier advisory and an expedited fix if the vulnerability is being actively
  exploited, and public credit for the reporter unless they decline. It adds a
  safe harbour for good-faith research and says where fixed releases and
  advisories are announced. Advisories are written from the new
  [docs/security-advisory-template.md](docs/security-advisory-template.md)
  ([#76](https://github.com/Hodeitek/hodeishield-attest-verifier/issues/76)).
- The Debian 13 base image (`debian:trixie-slim`) is pinned to a newer digest,
  `sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f`,
  published on 2026-10-06 and taken a week after its publication. The README's
  container commands, the container image and every CI job use it. The script
  is unchanged.

## v1.4.2 - 2026-10-12

`verify-attestation.sh` changes. sha256
`23dc7a87ede8a68dad5300eec966e3f73bec1b5badd35aed0db0f1bca54fa4a2`.

v1.4.1 was tagged but never released. The release job runs the test suite
before it signs anything, and it did not install curl, which the cleartext URL
tests added in v1.4.1 need; the tag run failed them, so nothing was signed or
published. v1.4.2 is v1.4.1 with that job fixed. The script differs from
v1.4.1's only in `VERIFIER_VERSION`. Everything listed under v1.4.1 below is
released for the first time in v1.4.2.

### Fixed
- The release job's tests did not install curl, so the v1.4.1 tag failed them
  and was not released. The job now installs curl as the pull request tests do.

## v1.4.1 - 2026-10-12

Tagged, not released: see v1.4.2. The tag's `verify-attestation.sh` (sha256
`50691c523aaffed00cad8ccdd43337e152874f52bd8ca9be890d75f043bd4e4e`) was never
signed or published.

### Security
- The loopback exception for cleartext `--status-keys` and `--status` URLs
  matched URL prefixes, so some URLs whose host is not loopback were treated as
  loopback, and a cleartext status key set was fetched with only a warning. Only
  `http://localhost`, `http://127.0.0.1` and `http://[::1]`, with an optional
  port, now count as loopback; the host is matched case-sensitively, so
  `http://LOCALHOST` is not loopback and a status key set from it is refused. A
  `?` or `#` directly after the host or the port is no longer treated as
  loopback either. A loopback fetch now ignores `~/.curlrc` and the proxy
  settings (it went to the proxy, in cleartext, when one was set), and a `{a,b}`
  or `[1-9]` in a URL is no longer expanded into several fetches. An
  attacker who can choose the URL could already serve their own keys over
  https, so this changes no verdict that `--anchor-file` does not already
  decide; use `--anchor-file` to bind the status key (Closes #70).

### Fixed
- The container image was not built for v1.4.0: the release job downloaded only
  some of the files that `SHA256SUMS` lists. It now reads the list from the
  verified `SHA256SUMS`; the first image is v1.4.2.
- A value given on the command line and printed back (`--expect-slug`,
  `--expect-issuer`, `--expect-nonce`, the URLs of `--status` and
  `--status-keys`, an unknown argument) and what curl says about a failed fetch
  reached the terminal as given. They are now printed with control characters
  and any byte outside printable ASCII as `\xHH`, like the values of a document
  (Closes #71).

### Changed
- The script is parsed by more bash parsers: the `10#` arithmetic (a leading
  zero is never octal) is written without it, and two other constructs that
  Semgrep's bash parser rejected are written another way. No behaviour change.
  CI now fails if `semgrep --lang bash` (pinned to an exact version) cannot
  parse `verify-attestation.sh` completely.
- README.md says that the "Attested content" block shows a character that is not
  printable as `?` and prints other text as UTF-8, while check lines and
  messages use `\xHH` (Closes #72).

## v1.4.0 - 2026-10-10

`verify-attestation.sh` changes. sha256
`dc6f227a0ae92d9e1fe8e9852fb0d4b22bfe6868f2690a6a0d91497348b01123`.

### Added
- `--json`: one JSON object on stdout and nothing else, with the verdict, the
  reason code that decided the exit code, every check, the attested content
  (only when the exit code is 0, with `--raw` also the signed posture), the
  values read from a document that did not verify (under `unverified`, not
  established) and the result of `--anchor-file`. The exit codes do not change;
  an argument error is JSON too (`reason` `usage`, exit 2). The schema is
  `hodeishield.verifier.result.v1`, described in
  [docs/security/json-output.md](docs/security/json-output.md); `tests/vectors.sh --json`
  checks it against every published vector (Closes #38).
- [`docs/security/keys.json`](docs/security/keys.json), the machine-readable
  list of the issuer's signing keys (schema `hodeishield.keys.statement.v1`),
  kept identical to `docs/security/keys.md` by a CI check. Releases from the
  next one publish it as `keys-statement.json`, in `SHA256SUMS` and signed with
  Sigstore (`keys-statement.json.sigstore.json`).
- [A decision record for the key anchor](docs/security/key-anchor.md): the
  signed statement, checked by `--anchor-file`, with "anchor could not be
  checked" as exit 2.
- `--anchor-file STATEMENT` (and `--anchor-bundle FILE`), from v1.4.0: the
  verifier runs `cosign verify-blob` on a key statement from a release, with the
  signing identity fixed in the script, and requires the key that signed (and,
  with `--status-list`, the status-list key) to be listed under the right role
  with a matching retirement. cosign 3.1.3 or later is needed for this option
  only; it may contact the Sigstore TUF repository. A statement that does not
  verify is exit 2, by design; a key it does not list is exit 1 (3 for the
  status-list key). See [Anchor the key](README.md#anchor-the-key).
- `--anchor-file` refuses a key statement from a release older than the
  verifier (exit 2): the release tag is read from the verified certificate and
  compared with the new `VERIFIER_VERSION`, shown by `--version`. A CI check
  keeps that version in step with this changelog and with the release tag.
- Test vectors with real Sigstore bundles for `--anchor-file`
  (`tests/vectors/v1/anchor/`), marked `requires: ["cosign"]` in the manifest;
  `tests/vectors.sh` reports them as skipped where cosign is missing. A check of
  the latest release's key statement in the live workflow.
- A daily check that the live key sets contain no key, and no retirement time,
  that `keys.json` does not list.
- A signed container image, from v1.4.0: `ghcr.io/hodeitek/hodeishield-attest-verifier`,
  tagged with the version, amd64, published when a release is published and
  signed by digest with Sigstore keyless signing, with an SBOM attestation.
  README.md, "A signed image", has the commands to verify and run it. Earlier
  releases have no image.
- Machine reason codes for every check, listed in
  [docs/security/reason-codes.md](docs/security/reason-codes.md). The text
  output is unchanged.

### Security
- `--anchor-file` read the release tag from a certificate cosign may not have
  verified. cosign reads a bundle that does not load as a Sigstore v0.3 bundle
  in its legacy format, and then verifies the certificate in `cert`, while the
  script read the tag from `verificationMaterial.certificate`. A genuine old
  signature could so be given a decoy certificate with a newer tag and pass the
  anti-rollback check. The bundle must now be exactly a v0.3 bundle before
  cosign runs (`anchor_bundle_unsupported`, exit 2), and cosign is asked a
  second time for the exact identity read from the certificate (a failure is
  `anchor_unverified`, exit 2). `--anchor-file` is new in this release; no
  earlier release is affected.
- `--anchor-file` bound the release workflow to this repository by name only.
  The verified certificate must now also carry this repository's numeric GitHub
  ID, `1340684886`, in Fulcio's Source Repository Identifier extension (OID
  1.3.6.1.4.1.57264.1.15), or the anchor could not be checked (exit 2), so a
  repository that takes over the name after a rename or deletion is not
  accepted. The decision record no longer presents publishing the draft release
  by hand as a mitigation: the statement is signed when a `v*` tag is pushed,
  so the anchor trusts any `v*` tag that `release.yml` of this repository built.
- `--check-kid` replaced the document's own kid in the revocation check. With
  `--status-list` and a document, `--check-kid OTHER` looked up `OTHER` and never
  the kid of the key that signed, so a document signed by a revoked key could end
  `GOOD`, exit 0. In this release's development line `--check-kid --raw` did the
  same, with `--raw` as the kid. Now the document's own kid (recomputed from the
  key bytes, and its header kid) is always looked up, and a `--check-kid` is
  looked up as well; either one listed is `REVOKED`. `--check-kid` must have the
  shape of a kid (a usage error, exit 2, otherwise). And `--status`,
  `--status-keys`, `--check-kid`, `--check-subject`, `--check-generated-at` and
  `--min-seq` given without `--status-list` were silently ignored and the run
  could end `VERIFIED`; each is now a usage error, exit 2 ("--status requires
  --status-list"). This also affected earlier releases.
- A value read from a document lost its trailing newlines before it was
  compared, so the comparison was not of the signed value: a signed slug
  `fixture-org` plus a newline satisfied `--expect-slug fixture-org`, and so for
  `--expect-nonce`, `--expect-issuer`, the issuer `--anchor-file` compares (on
  either side) and the `iss` and `kid` of a status list; the subject rule hashed
  the slug without them, and `--json` `unverified.slug` differed from
  `attested.slug`. Every such value is now read exactly as signed. A signed
  string holding a NUL byte, which the shell cannot hold, is a failed check
  (`nul_byte`, exit 1; `status_unknown_nul_byte`, exit 3, in a status list; a
  malformed statement, exit 2, in the `--anchor-file` issuer), never the string
  without it. This also affected earlier releases.
- Globals that a run does not always set were read from the caller's
  environment, which bash imports as shell variables. A standalone
  `--status-list` query (no document) took an exported `GENERATED` as the
  document's `generatedAt`, so a withdrawn `--check-subject` came out `GOOD`
  instead of `UNKNOWN`; an exported `SLUG` was checked as the document's subject,
  an exported `KID` or `DERIVED_KID` was looked up in the key rule, and
  `--json` reported them under `unverified`. Every such global is now set when
  the script starts, `--json` uses an explicit flag instead of testing whether a
  variable is set, and a test checks statically that every global read with a
  default is set before it is read. This also affected earlier releases.
- The numbers given as options were not checked. `--max-age-seconds 60s` made a
  test error, which read as "within the freshness window", so the run could end
  `VERIFIED`, exit 0; `--max-age-days` and `--now` were evaluated as bash
  arithmetic, in which a value such as `a[$(cmd)]` runs a command, so a wrapper
  that passed an untrusted value ran it. Each is now checked before any
  arithmetic: `--max-age-seconds` and `--max-age-days` take 1 to 9 digits,
  `--now` 1 to 12 (Unix seconds), `--min-seq` 1 to 18, and anything else is a
  usage error, exit 2 (`error: --now must be a Unix time in seconds ...`). A
  leading zero is decimal, not octal. `--now` must also be no later than
  9999-12-31T23:59:59Z (`error: --now is out of range`): a later time cannot be
  written as an RFC 3339 time, and the run then reported the document's dates
  as unparseable. This also affected earlier releases.
- The subject rule compared `generatedAt` with `notBefore` in whole seconds, so
  a document generated less than a second before a fractional `notBefore`
  (00:00:00.000 against 00:00:00.900) was `GOOD` instead of `REVOKED`. The TTL
  ceiling (`expiresAt - generatedAt`) and the validity ceiling of a status list
  (`nextUpdate - issuedAt`) were truncated the same way, so a window less than a
  second over either passed. All three now compare exact instants through the
  comparator the retirement checks use (one comparator for the script), and the
  messages give the exact window (`3600.5s`). A `notBefore` or `--check-generated-at`
  that is not an RFC 3339 time leaves the subject unknown, as the documentation
  says. This also affected earlier releases.
- `--check-subject` and `--check-generated-at` replaced the document's own slug
  and `generatedAt` in the subject rule. With `--status-list` and a document
  whose subject was withdrawn, `--check-subject OTHER` or a later
  `--check-generated-at` made the run end `GOOD`, exit 0. Now the document's own
  signed slug is always checked at its own signed `generatedAt`, and a
  `--check-subject` or `--check-generated-at` adds one more check (each defaults
  to the document's value); a withdrawal found by either is `REVOKED`. A query
  without a document is unchanged. This also affected earlier releases.
- Every `python3` the verifier runs (the canonical encoders, the document,
  key-set and statement readers, the `--json` writer) ran without `-I`, so the
  directory the verifier was run from came first on Python's module path: a
  `json.py` placed there ran inside every check and could decide the verdict.
  Each call is now `python3 -I` (isolated: no current or script directory on the
  path, no `PYTHON*` environment variables, no user site-packages), and so are
  the test runners'. This also affected earlier releases.

### Fixed
- Without GNU date (macOS), reading a time could ignore its offset. The last
  fallback, BSD `date -j -f`, ignores what follows the seconds, so
  `20:00:00+02:00` read as 20:00 UTC, two hours off; and the python3 fallback
  read a time without an offset as local time. The BSD path now takes only a
  UTC time (`Z`) and refuses any other (could not check, never a wrong time),
  and the python3 fallback refuses a time without an offset. GNU date was not
  affected. This also affected earlier releases.
- `not_yet_valid` (a document's `generatedAt`, or a status list's `issuedAt`,
  more than 300 s ahead of now) compared whole seconds, so a time up to a
  second beyond the allowance passed. Both now compare exact instants through
  the same comparator as the other time checks, with "now" as an RFC 3339
  time; the message gives the exact distance (`300.5s`). The age, expiry and
  staleness checks were already exact, "now" being a whole second.
- The `alg`, `kid` and `typ` of the protected header were read with `sed` in the
  caller's locale: under a UTF-8 locale a header kid holding a byte that is not
  valid UTF-8 was read as empty, so the run named another kid than under the C
  locale. The header is now read in the C locale, under any locale.
- The verdict depended on the locale. The embedded Python read the claims, the
  key sets and the status list in the locale's encoding, while other readers
  used UTF-8: under a locale such as `en_US.ISO-8859-1`, a genuine document
  carrying a non-ASCII character as raw UTF-8 (a framework label such as
  `ens—alto`) failed its signature, exit 1, and the `--claims` checks and the
  attested content could read different values. Every file is now opened as
  bytes or as UTF-8, every output that holds document text is UTF-8 or escaped,
  and every `python3` runs as `python3 -I -X utf8`, so its arguments and
  streams are UTF-8 too. A test that set `PYTHONIOENCODING`, which `-I`
  ignores, is replaced by one under a Latin-1 locale (in CI). This also affected
  earlier releases.
- An option given without its value exited 1, as if a check had failed. It is now
  a usage error, exit 2, with `error: --jws needs a value` (and likewise for
  every option that takes a value). For a file, URL, slug, number or time the
  next option is never taken as the value, so `--jwks --json` is a usage error;
  a kid, key or nonce is base64url or opaque and may start with `--`, so for
  those only an absent value is missing.
- The list of checks behind the reason codes lost a check made inside a
  subshell, and merged two different checks that share a code. Both are fixed;
  the text output is unchanged.
- A signed but empty `slug` (`""`) was accepted, and the subject rule of
  `--status-list` skipped an empty slug, so it never checked the document's own
  subject. It is now a failed check, `slug_empty` (exit 1), as an empty `iss`
  is, and the subject rule checks the document's slug even when it is empty.
  This also affected earlier releases.
- A signed but empty `iss` (`""`) was not a failed check: without
  `--expect-issuer` the document could end `VERIFIED` naming no issuer, and
  `--anchor-file` skipped its issuer check for it. It is now a failed check,
  `iss_empty` (exit 1), and the anchor's issuer check is never skipped
  (`anchor_issuer_mismatch`). The first part also affected earlier releases.
- The input files (`--attestation`, `--jws`, `--claims`, `--posture`, `--jwks`,
  and `--status`/`--status-keys` given as files) were read again by each check,
  `--claims` more than a dozen times, so a file that changed during the run could be
  checked as several documents, and an input given as a pipe such as
  `<(curl ...)` was empty after its first read. Each is now copied once into the
  private work directory right after the arguments are read, and only the copy
  is read. Messages name the file as it was given, escaped, never the copy (the
  claims of an `--attestation` are named "the claims in FILE").
- `--json`: the script defined `json_str()` twice, and the header reader of
  section 2 replaced the JSON string encoder that the object written without
  python3 relies on. The header reader is now `header_field()`; a test checks
  that no function is defined twice. No run reached the broken writer (python3
  is required before section 2 on every path), so no output changes.
- `--json`: `anchor.verified` was true when the run stopped after the key
  statement verified and before the membership or issuer check ran (an unknown
  kid, a document that could not be canonicalised, a status list that failed
  first). It is now true only when every anchor check that applies ran and held.
- The tests: a `--json` check in `tests/run.sh` that could not be evaluated (it
  raised, or it spanned several lines) was reported as passing, and so was a
  case of `tests/vectors.sh --json` on which the checker raised. Both are now
  failures with the traceback, and each harness checks itself first. The five
  checks written over several lines now run, and hold.
- The tests: the check that a forged verdict never starts a line read an output
  file that did not exist, and its strings carried a newline, which grep reads
  as a pattern that matches everything; it always passed. The helpers now read
  the output of the run they follow, refuse such a string, and the check is
  written as line-anchored patterns. It holds.
- The tests: the check that no global is read from the environment missed
  array reads with a default (`${ANCHOR_E[0]:-absent}`) and `:=`, and exempted
  a name declared `local` in any function. It reads those forms now, exempts a
  local only inside its own function, and checks itself on each; the two
  arrays it found are set when the script starts.
- The tests: the check that no function is defined twice read only the form
  `name()`, and missed `name ()`, `function name` and `function name()`. It
  reads every form now, and checks itself on each.
- The tests: the self-checks of the `--json` harness accepted any "not ok" for
  a check that raises, so one of them would still pass if such a check were
  reported as merely false. Each now requires its exact outcome ("could not be
  evaluated", or "false").
- The tests: the real-cosign test of a legacy-format bundle is refused by the
  bundle shape check before cosign runs, so it shows the shape check, not
  cosign's legacy fallback, which no bundle can now reach; its comment says so,
  and what each layer of the anchor covers. Two real-cosign tests (CI) are
  added for the second, exact-identity cosign call: the genuine v1.3.0 bundle
  passes it and its tag is read, and an identity that is not the verified
  certificate's is rejected by cosign, with no tag reported.

### Changed
- §6 item 2 of the verification document no longer says the Web PKI is the only
  channel for the attestation key: from the release that carries the key
  statement there is a second one, signed by this repository's release workflow.

### Documentation
- The `python3` commands shown in README.md, `docs/security/keys.md` and the
  verification document run as `python3 -I`, as the verifier's own do: they
  read downloaded files from the current directory, where a planted `json.py`
  would otherwise be imported.
- The reference `canon.py` of the verification document reads the claims as
  UTF-8 (`encoding="utf-8"`) and is run as `python3 -I -X utf8`, so under a
  locale that is not UTF-8 it re-derives the signed bytes, as the verifier does.
- [An evaluation of Rust ML-DSA-65 implementations](docs/security/rust-mldsa-evaluation.md)
  for a port of the verifier: version, stability, verification API, audits,
  FIPS 140-3, C or pure Rust, and WebAssembly for each candidate, with a
  recommendation and a date to look again. It does not run any candidate
  against the test vectors; that stays open and will be done in CI.

## v1.3.0 - 2026-10-08

`verify-attestation.sh` changes. sha256
`0e7d4a27f2834a69a7173731a7589bca6566355cedce11dfc9a4b71c25745552`.

### Security
- Every value taken from a document, key set or status list is printed with
  control characters (newline, carriage return, ESC) and any non-ASCII byte as a
  visible `\xHH` escape. Before, an edited document could carry a nonce, `iss`,
  `jti`, date or member name that forged lines such as an "Attested content"
  block or a `VERIFIED` verdict on stdout, above the real `FAIL` lines on stderr
  (the exit code was not affected). This affected every release from v1.0.0 to
  v1.2.1.

### Added
- Retired-key enforcement. A key in a key set may carry `hs_retired_at`, an RFC
  3339 UTC time with seconds (exactly `YYYY-MM-DDTHH:MM:SSZ`). For the
  attestation key set, a document whose signed `generatedAt` is at or after it
  fails as `retired_key` (exit 1, `VERIFICATION FAILED`, not `EXPIRED`), an
  earlier one passes with a line saying the key is retired, and a malformed
  value makes the key set invalid (exit 2). For the status-list key set, a list
  issued at or after the retirement of its key is unknown (exit 3), and so is a
  malformed value. The instants are compared exactly, to the millisecond. A
  retired key that is not the selected one has no effect, and `--pub-b64url`,
  which has no JWK, is not affected. Earlier versions ignore the member.
- Nine test vectors for it (`retired-key-*`, `retired-other-key-*` and
  `status-retired-key-*`) appended to `tests/vectors/v1/`, with the new codes
  `retired_key`, `jwks_retired_at_malformed`, `status_unknown_retired_key` and
  `status_unknown_retired_at_malformed`; no existing vector changed.
- Five more test vectors for key sets that cannot be read one way
  (`jwks-duplicate-kid`, `jwks-keys-not-array`, `status-keys-duplicate-kid`,
  `status-keys-not-array`, `status-keys-entry-not-object`). The set now has 115
  cases; the first 101 are unchanged.
- `docs/security/keys.md`: the versioned list of the current signing keys (the
  attestation key and the status-list key), how to check them yourself, and the
  rotation policy. The README "Pinning the key" section points to it.
- `--raw`: also print the full signed posture JSON, for a document that verifies.
- `--expect-kid KID`: require that the key that signed the attestation has this
  kid, compared with the kid recomputed from the key bytes. Repeat it to pin two
  kids through a rotation overlap. A mismatch is a failed check (exit 1,
  `unexpected_kid`); a value that is not the shape of a kid is a usage error
  (exit 2). It is not `--check-kid`, which looks a kid up in a status list, and
  it does not apply to the status-list signing key.
- Documentation corrections: the Compatibility section gives the real exit codes
  for an unknown format version (2 for an attestation, 3 for a status list);
  "Unknown is not good" says a fetch failure is exit 2; "What the output shows"
  lists exactly what a run that does not verify still prints.
- README: a Compatibility section (format versions per verifier version, the
  90-day notice, latest release only), "What the output shows", and
  `--expect-kid` in "Pinning the key".
- Tests for all of the above, including a check that no output refers to a
  document that is not public.
- Issue form for "the verifier cannot run or cannot check", and a contact link
  to private vulnerability reporting.
- Links to the guides on docs.hodeishield.com, and a pointer to hodeishield.com
  for organisations that want to publish their own attestations.
- README and verification document §6: what the key fingerprint to pin is (the
  `kid`), and a command that computes it from a downloaded `jwks.json`.
- This changelog.

### Fixed
- A verified document with a non-ASCII framework label no longer ends in an
  error when Python's stdout is not UTF-8 (`PYTHONIOENCODING=ascii`); a display
  problem cannot change the verdict.
- `--expect-kid` validates its value in the C locale, so an accented letter is a
  usage error (exit 2) under a UTF-8 locale instead of a failed check.
- The `UNKNOWN` verdict text no longer says a list "you could not fetch" is
  unknown: a list that could not be fetched is exit 2, and `UNKNOWN` (exit 3) is
  a list that was obtained but does not verify, or cannot settle the subject.

### Changed
- A key set that is not an array of objects under `keys`, or that has two keys
  with the same `kid`, is invalid: exit 2 for `--jwks`, unknown (exit 3) for
  `--status-keys`. Before, the first entry won, so a retirement marker could be
  dodged by ordering, and a status key set with `keys` as an object or with a
  non-object entry was read inconsistently (or made `jq` exit 5).
- `--pub-b64url` together with `--jwks` is a usage error (exit 2). Before, the
  key set was silently ignored and the run could exit 0 on a path that did not
  exist.
- The unknown-kid message no longer says a retired key leaves the published key
  set at the end of its overlap; by policy, a retired key stays published and is
  marked with `hs_retired_at`.
- Verification document §7: a retired key stays in the published key set, marked
  as retired, instead of leaving it at the end of its overlap. A document signed
  by a retired key is acceptable only if its `generatedAt` is before the
  retirement time, and a compromise is handled by status-list revocation, not by
  retirement. §6 item 2 points to `docs/security/keys.md`.
- **Output change.** The overall band, the frameworks and the other claims about
  the organisation are no longer printed before the checks have finished. They
  appear in an "Attested content" block just before the verdict, and only when
  the document verifies (exit 0, or `GOOD` in `--status-list` mode). A document
  that is tampered, expired, revoked, of unknown status or that could not be
  checked prints `attested content withheld: this document did not verify`
  instead. The full posture JSON, which was printed every time, is now printed
  only with `--raw`, and under the same rule. A script that read the band or
  the posture JSON from the output of a failed run no longer finds it; exit
  codes are unchanged.
- `--help` prints a short usage (the options, the exit codes, where to read
  more) instead of the whole header comment of the script.
- The messages no longer point to a design document that is not public. The
  status-list header and the `UNKNOWN` verdict point to
  `docs/security/attest-verification.md` §7.1, which has a new paragraph,
  "Unknown is not good".
- Verification document §7.1: the "Unknown is not good" paragraph, a note
  that the sample output in §4.3 predates the attested-content change, and two
  passages that named a non-public design document no longer do.
- CONTRIBUTING: "Issues" (when a fixed issue is closed) and "Design" (shared
  vocabulary for designing a change).
- Verification document brought up to date with v1.2.1 (ML-DSA capability gate,
  the `EXPIRED` verdict).

### Tests
- The mutant check can be skipped locally with `VERIFIER_SKIP_MUTANTS=1`, which
  allows contributors to run the suite without building the signature-disabled
  verifier. CI always runs the mutant check and fails if the variable is set in
  a GitHub Actions environment.

## v1.2.1 - 2026-10-06

`verify-attestation.sh` changes. sha256
`16dcf76978f0556e259385f676699a8bf11abaa94288ae1cc05ddf596b1ce7d0`.

### Fixed
- LibreSSL was reported as an ML-DSA capable OpenSSL. The toolchain gate now
  checks that `openssl version` names OpenSSL, that it is at least 3.5, and that
  it offers ML-DSA-65; each failure says why and exits 2. Exit codes and
  verdicts are unchanged for supported toolchains.

### Changed
- Renovate configuration removed; container image digests and the cosign
  version are bumped by hand in periodic reviews.

### Tests
- New assertions for a LibreSSL version string and an OpenSSL without ML-DSA-65,
  and a CI job running the verifier with real LibreSSL.

## v1.2.0 - 2026-10-06

`verify-attestation.sh` byte-identical to v1.1.0.

### Added
- `tests/vectors/v1/`: 101 fixed test vectors for `attest.attestation.v1` and
  `attest.statuslist.v1`, with test-only keys.
- `tests/mutants.sh`: shows that a verifier with the signature check disabled
  is caught by the 24 `signature_only` vectors.

## v1.1.0 - 2026-10-06

### Changed
- A genuine attestation that is only expired ends with `EXPIRED - the
  signature is valid, but this attestation expired on <expiresAt>`. The exit
  code is still 1; any other failure still ends with `VERIFICATION FAILED`.

### Added
- README: share the link rather than the file; run the verifier in a container
  without installing anything (Docker or Podman), including `--status-list`.
- CONTRIBUTING states that the working language is English.
- Container route workflow and `tests/container.sh`.

## v1.0.1 - 2026-09-29

### Security
- Any JSON member that appears more than once in the same object is rejected
  (`duplicate_key`). No verdict changed, since duplicates already resolved to
  the signed value, but the output could mislead a reader keeping the first
  copy. Attestation, `--claims` file and protected header: exit 1. Key
  document: exit 2. Status list, its key set and header: exit 3.
- The attestation key is selected from the JWKS as JSON, by `kid`.

### Tests
- `tests/run.sh` grows to 57 cases.

## v1.0.0 - 2026-09-29

First public release.

### Security
- The verifier judges only what the signature covers; a member the signature
  does not cover is rejected (`unsigned_member`).

### Added
- `scripts/attest/verify-attestation.sh`, the offline verifier, with
  `--status-list` revocation checking.
- CI (shellcheck, offline suite, old-OpenSSL exit code), a daily live check
  against production, and releases with `SHA256SUMS` and Sigstore keyless
  bundles.
