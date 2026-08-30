# Local Evaluation Execution Attestation Design

## Purpose

Benchmark qualification must depend on host-issued execution evidence, not an
Adapter configuration field or an embedded self-selected key. One local Ed25519
authority represents one installation trust domain. Rotating that key invalidates
all prior execution, approval, aggregate receipt, and model-configuration grants.

## Trust root and key custody

The installation creates one authority explicitly with
`code-security-eval authority init --key-dir DIR`. The operation creates a new
directory atomically and never overwrites an existing key. The directory mode is
`0700`, the 32-byte raw Ed25519 private key is `0600`, and the 32-byte raw public
key is `0444`. Key reads use `O_NOFOLLOW`, require a regular file with one link,
perform a descriptor-pinned bounded read, and recheck stable metadata. The private
key is never written to an artifact or log.

The authority identity is `SHA256(raw_public_key)`. AppConfig owns the only
qualification trust anchor:

```toml
[qualification_authority]
public_key = "/absolute/or/config-relative/qualification-authority/public.key"
sha256 = "<64 lowercase hex>"
```

A model cannot select a different key. Any `benchmark_qualified` model requires
this installation-level table. There is no fallback or multi-key grace period.

## Execution statements

External execution records a strict bounded transcript without raw prompts,
responses, repository text, credentials, or secrets. Each invocation records only
the fresh opaque task ID, trial identity, target/kind, canonical request digest,
raw response digest, host-normalized result digest, status, bounded telemetry, and
a host task-binding digest.

An `execution-attestation-v1` statement binds:

- purpose: `candidate_execution`, `reference_execution`, or `reference_approval`;
- authority public-key digest and frozen runner version;
- the canonical manifest before generated bundle fields;
- every covered document digest except the attestation document itself;
- transcript, profile, benchmark protocol, control suite, task packet set, and
  exact trial identities;
- for approval, the source reference bundle and approval document digests.

The signature covers canonical RFC 8785 bytes. The ordinary content-addressed
bundle then includes the signature, avoiding a circular bundle-ID signature.

`run` and `baseline refresh` may sign only the real external-process path when an
explicit private key is supplied. Injected handlers, fake executors, and
conformance runs cannot be signed. `baseline approve` first verifies a
`reference_execution` statement, adds the approval, and re-signs the approved
copy as `reference_approval`.

## Qualification and configuration

`qualify-suite` receives only a trusted public key and its pinned digest. It
reopens all 49 source bundles and requires the same authority on one scanner
candidate execution, 24 capability candidate executions, and 24 approved
reference executions. It verifies signatures, covered bundle content, transcripts,
profiles, protocols, control-suite and packet-set bindings, runner version, and
trial identities before evaluating existing gates.

The aggregate receipt stores `authorityDigest`. Structural receipt verification
without a caller-supplied trusted authority is allowed for inspection but never
grants benchmark qualification. AppConfig supplies its installation authority to
the receipt verifier and rejects absent, mismatched, rotated, unsigned, legacy,
or self-signed evidence.

## External Adapter privacy

`evaluationProvenance` is removed from Adapter config and cannot affect authority.
`ExternalJsonAdapter.invoke` creates a fresh `secrets.token_hex(32)` task identity
for every invocation. No task ID includes a tree, fixture, packet, suite, or other
stable digest fragment. The canonical request and request ID bind the random ID;
the host retains the response-to-task mapping.

## CLI changes

- `authority init --key-dir DIR` creates the installation key pair.
- `run` and `baseline refresh` accept `--attestation-private-key`.
- `baseline approve` requires `--attestation-private-key`.
- `qualify` and `qualify-suite` require
  `--trusted-authority-public-key` and `--trusted-authority-sha256`.
- `verify` accepts the trusted public-key pair; without it, verification is
  explicitly non-authorizing.

The external Adapter config schema advances to v2 and no longer contains an
authorization or provenance field.

## Failure behavior

Malformed keys, unsafe paths, wrong permissions, signature failure, unsupported
runner versions, transcript gaps or duplicates, wrong purposes, mixed authorities,
or content-binding mismatches are `NOT_EVALUABLE`. They cannot be converted into
`not_qualified` or silently ignored. No network is used for trust verification.

