#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Hodeitek S.L.
"""Generate the committed test vectors in tests/vectors/v2/.

Version 2 of the attestation (`attest.attestation.v2` nesting
`attest.posture.v2`) adds three signed control counts to the posture. This
script produces the cases that are specific to it: genuine v2 documents, the
counts and their bounds, the version pairing, and the members a v1 document
must not carry. Everything the two versions share (headers, keys, JSON
strictness, revocation, anchors) is covered by tests/vectors/v1, which is
unchanged and still passes.

It signs with the same TEST-ONLY keys as v1 (copied byte for byte into
tests/vectors/v2/keys, so that the directory is self-contained), through
tests/lib/mint.py. ML-DSA signing is randomised: running it again does not
reproduce the committed bytes. The vectors ARE the committed files;
tests/vectors.sh checks them against SHA256SUMS and runs them.

  python3 tests/lib/gen_vectors_v2.py           first generation (refuses to
                                                overwrite a case file)
  python3 tests/lib/gen_vectors_v2.py --extend  add only missing files and ids
  python3 tests/lib/gen_vectors_v2.py --force   overwrite everything
"""
import argparse
import hashlib
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_vectors as gv  # noqa: E402

V2 = os.path.join(gv.ROOT, "tests", "vectors", "v2")
DOC2, POST2 = "attest.attestation.v2", "attest.posture.v2"
DOC1, POST1 = "attest.attestation.v1", "attest.posture.v1"
MAX_PUBLISHED_CONTROLS = 4096


class Gen2(gv.Gen):
    def path(self, rel):
        return os.path.join(V2, rel)

    def attest2(self, rel, controls="12,9,3", **kw):
        """A v2 document unless kw says otherwise; controls is published,measured,declared."""
        o = {"doc_version": DOC2, "posture_version": POST2}
        if controls is not None:
            o["controls"] = controls
        o.update(kw)
        self.attest(rel, **o)


def build(g):
    # the v1 TEST-ONLY keys, byte for byte; never new key material
    for name in ("test-only-issuer.pem", "test-only-issuer-jwks.json", "test-only-other.pem",
                 "test-only-other-jwks.json", "test-only-status.pem", "test-only-status-jwks.json"):
        g.make("keys/" + name, lambda p, n=name: shutil.copyfile(os.path.join(gv.V1, "keys", n), p))

    A, S = "attestations/", "status-lists/"
    COMMON = ["--jwks", gv.J_ISSUER, "--expect-slug", gv.SLUG, "--expect-issuer", gv.ISS,
              "--now", str(gv.NOW)]
    OK = "VERIFIED — this document was signed"

    def sha(rel):
        return gv.sha_envelope(g, rel)

    # ---- genuine v2 documents ------------------------------------------------
    g.attest2(A + "valid.json")
    g.make("jws/valid-detached.jws", lambda p: open(p, "w").write(
        json.load(open(g.path(A + "valid.json")))["attestation"]["signature"] + "\n"))
    g.make("claims/valid.json", lambda p: json.dump(
        json.load(open(g.path(A + "valid.json")))["attestation"]["claims"], open(p, "w"), indent=2))
    g.make("jws/valid-attached.jws", lambda p: g.run_mint(
        "attach", "--doc", g.path(A + "valid.json"), "--out", p))
    sha_valid = sha(A + "valid.json")

    g.case("v2-valid-detached", "A genuine v2 document (12 controls published: 9 measured, 3 declared) verifies.",
           ["--attestation", A + "valid.json"] + COMMON, 0, "verified", OK, canonical_sha256=sha_valid)
    g.case("v2-valid-jws-claims", "The same v2 document as a detached JWS plus a claims file verifies.",
           ["--jws", "jws/valid-detached.jws", "--claims", "claims/valid.json"] + COMMON, 0, "verified", OK,
           canonical_sha256=sha_valid)
    g.case("v2-valid-attached", "The same v2 document as an attached JWS alone verifies; the counts are decoded "
           "from the payload.", ["--jws", "jws/valid-attached.jws"] + COMMON, 0, "verified",
           "the embedded payload equals the bytes re-derived", canonical_sha256=sha_valid)
    g.case("v2-counts-shown", "A verified v2 document prints its three control counts.",
           ["--attestation", A + "valid.json"] + COMMON, 0, "verified", "controls published: 12")

    g.status(S + "empty.json", issued_at=gv.LIST_AT, next_update=gv.LIST_NEXT, seq=7)
    g.case("v2-status-good", "A genuine v2 document on a verified list that revokes nothing is good.",
           ["--status-list", "--status-keys", gv.J_STATUS, "--attestation", A + "valid.json"] + COMMON
           + ["--status", S + "empty.json"], 0, "good", "GOOD — not revoked, per a verified status list",
           canonical_sha256=sha_valid, status_canonical_sha256=gv.sha_status(g, S + "empty.json"))

    # ---- the counts are signed -----------------------------------------------
    def shift(d):
        p = d["attestation"]["claims"]["posture"]
        p["controlsMeasured"], p["controlsDeclared"] = 10, 2   # still adds up to 12
    g.edit(A + "valid.json", A + "tampered-counts.json", shift)
    g.case("v2-tampered-counts", "The measured and declared counts changed after signing, keeping their sum: "
           "only the signature notices.", ["--attestation", A + "tampered-counts.json"] + COMMON, 1,
           "signature_invalid", "SIGNATURE DOES NOT VERIFY", signature_only=True)

    def to_v1(d):
        c = d["attestation"]["claims"]
        c["docVersion"], c["posture"]["version"] = DOC1, POST1
        for k in ("controlsPublished", "controlsMeasured", "controlsDeclared"):
            del c["posture"][k]
    g.edit(A + "valid.json", A + "relabelled-v1.json", to_v1)
    g.case("v2-relabelled-as-v1", "A v2 document stripped of its counts and relabelled v1: both versions and "
           "both domain separators are signed, so the signature fails.",
           ["--attestation", A + "relabelled-v1.json"] + COMMON, 1, "signature_invalid",
           "SIGNATURE DOES NOT VERIFY", signature_only=True)

    # the opposite relabelling: a genuine v1 document, signed as v1, with the version
    # members rewritten to v2 and the three counts added afterwards
    def v1_signed_as_v2(p):
        tmp = p + ".v1.tmp"
        g.run_mint("attest", "--key", g.path(gv.K_ISSUER), "--out", tmp, "--slug", gv.SLUG, "--iss", gv.ISS,
                   "--generated-at", gv.GEN, "--expires-at", gv.EXP, "--framework", "iso27001=substantial",
                   "--framework", "nis2=basic")
        d = json.load(open(tmp))
        os.unlink(tmp)
        c = d["attestation"]["claims"]
        c["docVersion"], c["posture"]["version"] = DOC2, POST2
        c["posture"].update(controlsPublished=12, controlsMeasured=9, controlsDeclared=3)
        json.dump(d, open(p, "w"), indent=2)
    g.make(A + "relabelled-v1-as-v2.json", v1_signed_as_v2)
    g.case("v2-v1-signed-relabelled-as-v2", "A genuine v1 document relabelled v2 with the three counts added: "
           "the version is signed, in the domain separator and in the version member, so the signature fails.",
           ["--attestation", A + "relabelled-v1-as-v2.json"] + COMMON, 1, "signature_invalid",
           "SIGNATURE DOES NOT VERIFY", signature_only=True)

    # ---- invariants ----------------------------------------------------------
    g.attest2(A + "counts-mismatch.json", controls="12,9,2")
    g.case("v2-counts-mismatch", "Genuinely signed, but measured + declared (9 + 2) is not published (12).",
           ["--attestation", A + "counts-mismatch.json"] + COMMON, 1, "control_counts_mismatch",
           "control_counts_mismatch", absent=["SIGNATURE DOES NOT VERIFY"])
    g.attest2(A + "counts-over.json", controls="3,3,3")
    g.case("v2-counts-exceed", "Genuinely signed, but measured + declared (3 + 3) exceeds published (3).",
           ["--attestation", A + "counts-over.json"] + COMMON, 1, "control_counts_mismatch",
           "control_counts_mismatch")

    gated = {"visibility": "gated", "framework": [], "last_checked_at": "none"}
    g.attest2(A + "gated-zero.json", controls="0,0,0", **gated)
    g.case("v2-gated-redacted", "A gated v2 document with no coverage, heartbeat, band or counts verifies.",
           ["--attestation", A + "gated-zero.json"] + COMMON, 0, "verified", "no control counts")
    g.attest2(A + "gated-counts.json", controls="5,4,1", **gated)
    g.case("v2-gated-counts-leak", "A gated v2 document that is otherwise redacted but signs non-zero counts.",
           ["--attestation", A + "gated-counts.json"] + COMMON, 1, "redaction_violation",
           "redaction_violation")

    # ---- bounds --------------------------------------------------------------
    top = MAX_PUBLISHED_CONTROLS
    g.attest2(A + "max-controls.json", controls="%d,%d,0" % (top, top))
    g.case("v2-max-controls", "Exactly %d published controls, the bound, verifies." % top,
           ["--attestation", A + "max-controls.json"] + COMMON, 0, "verified", OK,
           canonical_sha256=sha(A + "max-controls.json"))
    g.attest2(A + "over-max-controls.json", controls="%d,%d,0" % (top + 1, top + 1))
    g.case("v2-over-max-controls", "%d published controls, one over the bound: the encoder refuses it." % (top + 1),
           ["--attestation", A + "over-max-controls.json"] + COMMON, 2, "canonicalise_failed",
           "could not canonicalise")
    g.make("jws/over-max-attached.jws", lambda p: g.run_mint(
        "attach", "--doc", g.path(A + "over-max-controls.json"), "--out", p))
    g.case("v2-over-max-attached", "The same as an attached JWS: the payload does not decode as an envelope, "
           "which is a failure (1).", ["--jws", "jws/over-max-attached.jws"] + COMMON, 1,
           "payload_not_envelope", "decode: control count out of range")

    # ---- version pairing and unknown versions --------------------------------
    g.attest2(A + "env2-posture1.json", posture_version=POST1)
    g.case("mixed-envelope-v2-posture-v1", "A v2 envelope nesting a v1 posture, genuinely signed: refused "
           "before any signature work.", ["--attestation", A + "env2-posture1.json"] + COMMON, 2,
           "canonicalise_failed", "could not canonicalise")
    g.attest2(A + "env1-posture2.json", doc_version=DOC1)
    g.case("mixed-envelope-v1-posture-v2", "A v1 envelope nesting a v2 posture, genuinely signed: refused.",
           ["--attestation", A + "env1-posture2.json"] + COMMON, 2, "canonicalise_failed",
           "could not canonicalise")
    g.make("jws/env2-posture1-attached.jws", lambda p: g.run_mint(
        "attach", "--doc", g.path(A + "env2-posture1.json"), "--out", p))
    g.case("mixed-attached", "The v2-over-v1 hybrid as an attached JWS: not an envelope (1).",
           ["--jws", "jws/env2-posture1-attached.jws"] + COMMON, 1, "payload_not_envelope",
           "decode: wrong domain separator")
    g.attest2(A + "unknown-v3.json", doc_version="attest.attestation.v3", posture_version="attest.posture.v3")
    g.case("unknown-version", "A genuinely signed attest.attestation.v3: an unknown version is refused (2).",
           ["--attestation", A + "unknown-v3.json"] + COMMON, 2, "canonicalise_failed",
           "could not canonicalise")

    # ---- the members themselves ----------------------------------------------
    g.attest2(A + "v1-with-counts.json", doc_version=DOC1, posture_version=POST1)
    g.case("v1-carrying-counts", "A genuine v1 document carrying the three count members: v1 does not sign "
           "them, so they are unsigned members.", ["--attestation", A + "v1-with-counts.json"] + COMMON, 1,
           "unsigned_member", "posture.controlsPublished")

    def set_count(v, key="controlsDeclared"):
        def f(d):
            p = d["attestation"]["claims"]["posture"]
            if v is KeyError:
                del p[key]
            else:
                p[key] = v
        return f
    for cid, rel, v, what in (
            ("v2-count-missing", "count-missing.json", KeyError, "controlsDeclared is absent"),
            ("v2-count-negative", "count-negative.json", -3, "controlsDeclared is -3"),
            ("v2-count-fraction", "count-fraction.json", 3.0, "controlsDeclared is 3.0"),
            ("v2-count-string", "count-string.json", "3", 'controlsDeclared is the string "3"'),
            ("v2-count-boolean", "count-boolean.json", True, "controlsDeclared is true")):
        g.edit(A + "valid.json", A + rel, set_count(v))
        g.case(cid, "A v2 document where %s: not a JSON integer in range, refused (2)." % what,
               ["--attestation", A + rel] + COMMON, 2, "canonicalise_failed", "could not canonicalise")
    g.edit_text(A + "valid.json", A + "count-exponent.json",
                lambda t: t.replace('"controlsDeclared": 3', '"controlsDeclared": 3e0', 1))
    g.case("v2-count-exponent", "A v2 document where controlsDeclared is 3e0: an exponent is not an integer (2).",
           ["--attestation", A + "count-exponent.json"] + COMMON, 2, "canonicalise_failed",
           "could not canonicalise")


def write_outputs(g):
    mpath = g.path("vectors.json")
    cases = g.cases
    if g.mode == "extend" and os.path.exists(mpath):
        old = json.load(open(mpath))["cases"]
        have = {c["id"] for c in old}
        cases = old + [c for c in g.cases if c["id"] not in have]
    doc = {
        "format": "attest.attestation.v2",
        "statusListFormat": "attest.statuslist.v1",
        "vectorsVersion": "v2",
        "note": "Paths are relative to this directory; run the verifier from here. "
                "expect.exit and expect.code are the contract; expect.match is the "
                "reference script's English.",
        "cases": cases,
    }
    with open(mpath, "w") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    sums = []
    for dp, _, fns in os.walk(V2):
        for fn in fns:
            rel = os.path.relpath(os.path.join(dp, fn), V2)
            if rel != "SHA256SUMS":
                sums.append((rel, hashlib.sha256(open(os.path.join(dp, fn), "rb").read()).hexdigest()))
    with open(g.path("SHA256SUMS"), "w") as fh:
        for rel, h in sorted(sums):
            fh.write("%s  %s\n" % (h, rel))
    return len(cases)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--extend", action="store_true", help="add missing files and cases only")
    ap.add_argument("--force", action="store_true", help="overwrite existing files")
    a = ap.parse_args()
    if a.extend and a.force:
        raise SystemExit("gen_vectors_v2: --extend and --force are exclusive")
    mode = "force" if a.force else "extend" if a.extend else "new"
    if mode == "new" and os.path.isdir(os.path.join(V2, "attestations")) and os.listdir(os.path.join(V2, "attestations")):
        raise SystemExit("gen_vectors_v2: tests/vectors/v2 already has case files. "
                         "Use --extend to add cases, --force to overwrite.")
    g = Gen2(mode)
    build(g)
    n = write_outputs(g)
    print("gen_vectors_v2: %d cases, mode %s" % (n, mode))


if __name__ == "__main__":
    main()
