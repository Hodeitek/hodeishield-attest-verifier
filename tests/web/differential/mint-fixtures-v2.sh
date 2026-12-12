#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hodeitek S.L.
# =============================================================================
# mint-fixtures-v2.sh - how the version 2 fixtures of cases.json were made
# (fixtures/v2-*). Signing is randomised, so running this again writes different
# bytes: the committed files are the fixtures, this script is how to make more like
# them. It is separate from mint-fixtures.sh so that running either does not replace
# the files of the other. It signs with the TEST-ONLY keys of tests/vectors/v2/keys,
# which sign nothing real, through tests/lib/mint.py.
#
#   bash tests/web/differential/mint-fixtures-v2.sh
#
# Needs OpenSSL >= 3.5 and python3, as the verifier does.
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
V2="$ROOT/tests/vectors/v2"
FX="$HERE/fixtures"
MINT=(python3 -I "$ROOT/tests/lib/mint.py")

# a v2 document like the vectors' valid.json, with this published,measured,declared
att() {
  "${MINT[@]}" attest --key "$V2/keys/test-only-issuer.pem" --slug fixture-org --iss https://issuer.test \
    --generated-at 2026-01-01T00:00:00.000Z --expires-at 2026-01-01T00:15:00.000Z \
    --doc-version attest.attestation.v2 --posture-version attest.posture.v2 --controls "$2" \
    --framework iso27001=substantial --framework nis2=basic --out "$FX/$1"
}

# the text of a signed count is changed after signing, so each of these is a signed
# document whose bytes were then edited
att v2-neg-zero-count.json 12,12,0
att v2-dup-count-signed-first.json 12,9,3
att v2-dup-count-signed-last.json 12,9,3
att v2-nan-count.json 12,9,3
python3 -I - "$FX" <<'PY'
import sys
fx = sys.argv[1]
def edit(name, old, new):
    p = fx + "/" + name
    t = open(p).read()
    if t.count(old) != 1:
        raise SystemExit("mint-fixtures-v2: %r not found once in %s" % (old, name))
    open(p, "w").write(t.replace(old, new))
edit("v2-neg-zero-count.json", '"controlsDeclared": 0', '"controlsDeclared": -0')
# the signed value first, then another value for the same member (the last one would win in a lenient reader)
edit("v2-dup-count-signed-first.json", '"controlsDeclared": 3', '"controlsDeclared": 3,\n        "controlsDeclared": 4')
# another value first, then the signed value last
edit("v2-dup-count-signed-last.json", '"controlsDeclared": 3', '"controlsDeclared": 4,\n        "controlsDeclared": 3')
edit("v2-nan-count.json", '"controlsDeclared": 3', '"controlsDeclared": NaN')
PY

# attached payloads whose domain separator says v1 while the version member says v2: the
# signature is over the bytes as they are, so it holds and only the reader can refuse them
python3 -I - "$ROOT/tests/lib" "$V2" "$FX" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import mint
v2, fx = sys.argv[2], sys.argv[3]
key = v2 + "/keys/test-only-issuer.pem"
kid = mint.kid_of(mint.raw_pub(key))
SEP2, SEP1 = b"hodei-shield.attest.attestation.v2", b"hodei-shield.attest.attestation.v1"
PSEP2, PSEP1 = b"hodei-shield.attest.posture.v2", b"hodei-shield.attest.posture.v1"
claims = {"docVersion": "attest.attestation.v2", "iss": "https://issuer.test", "kid": kid,
          "jti": "00000000-0000-4000-8000-000000000000", "nonce": None, "overallBand": "basic",
          "posture": {"version": "attest.posture.v2", "slug": "fixture-org", "orgName": "Fixture Org (test only)",
                      "visibility": "public", "generatedAt": "2026-01-01T00:00:00.000Z",
                      "expiresAt": "2026-01-01T00:15:00.000Z", "lastCheckedAt": "2026-01-01T00:00:00.000Z",
                      "frameworks": [{"code": "iso27001", "label": "ISO27001", "band": "substantial"},
                                     {"code": "nis2", "label": "NIS2", "band": "basic"}],
                      "controlsPublished": 12, "controlsMeasured": 9, "controlsDeclared": 3}}
good = mint.envelope_bytes(claims)
assert good.startswith(SEP2) and good.count(PSEP2) == 1
def attached(name, payload):
    h, _, s = mint.detached_jws(key, kid, mint.ATTEST_TYP, payload).split(".")
    open(fx + "/" + name, "w").write(h + "." + mint.b64url(payload) + "." + s + "\n")
# the separator of the envelope is the v1 one; E1 and the posture still say v2
attached("v2-attached-envelope-separator-v1.jws", good.replace(SEP2, SEP1, 1))
# the separator of the posture is the v1 one; F1 still says v2
attached("v2-attached-posture-separator-v1.jws", good.replace(PSEP2, PSEP1, 1))
PY
