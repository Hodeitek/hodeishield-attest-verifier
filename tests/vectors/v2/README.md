# Test vectors v2

Fixed inputs and expected outcomes for what `attest.attestation.v2` adds to
`attest.attestation.v1`. Read `../v1/README.md` first: the manifest format,
the exit classes, the `code` values and the way to run another implementation
against a set are the same here. This file only lists what is different.

## What version 2 adds

An `attest.attestation.v2` envelope nests an `attest.posture.v2` posture, and
nothing else. The posture carries the eight fields of version 1, then three
signed counts (F9 to F11 of section 4.4 of
`docs/security/attest-verification.md`):

| Member | Meaning |
|---|---|
| `controlsPublished` | the number of controls this posture publishes |
| `controlsMeasured` | of those, the number an automated check read recently. A reading that found a problem still counts: this is a count of readings, not of results |
| `controlsDeclared` | of those, the number the organisation described without such a reading |

Each is a JSON integer from 0 to 4096 (no fraction, no exponent, not a string,
not a boolean) and is required in version 2. In a version 1 document the same
members are unsigned and refused. A verifier checks two rules on a document
whose signature holds:

- `controlsMeasured + controlsDeclared` must equal `controlsPublished`;
  otherwise `control_counts_mismatch` (exit 1);
- a `gated` posture must carry `0`, `0`, `0`; otherwise `redaction_violation`
  (exit 1).

The pairing is strict: a v2 envelope over a v1 posture, a v1 envelope over a
v2 posture, and any other version are refused before any signature is checked
(`canonicalise_failed`, exit 2, for claims; `payload_not_envelope`, exit 1, for
an attached payload that does not decode).

## TEST-ONLY keys: never trust them

`keys/` holds byte-for-byte copies of the throwaway keys of `../v1/keys/`, so
that this directory is self-contained. The warning of `../v1/README.md` applies
to them unchanged: they sign nothing real.

## Layout

- `vectors.json`: the manifest (`format` is `attest.attestation.v2`).
- `attestations/`, `jws/`, `claims/`: input documents.
- `status-lists/`: one valid, empty status list for the revocation case.
- `keys/`: the TEST-ONLY keys.
- `SHA256SUMS`: sha-256 of every file in this directory except itself.

## Relabelling

The version is signed twice, in the domain separator and in the version member, so
relabelling a document in either direction breaks the signature (`signature_invalid`,
exit 1): `v2-relabelled-as-v1` strips the counts from a version 2 document and calls
it version 1; `v2-v1-signed-relabelled-as-v2` takes a version 1 document, calls it
version 2 and adds the counts. Version 2 inputs are also compared between the script
and the page in `tests/web/differential/cases.json` (fixtures made by
`tests/web/differential/mint-fixtures-v2.sh`).

## Regenerating

`python3 tests/lib/gen_vectors_v2.py` rewrites the set from scratch with fresh
signatures; `--extend` keeps the existing files and only refreshes the manifest
and `SHA256SUMS`. A vector that changes is a deliberate act: review the diff.
