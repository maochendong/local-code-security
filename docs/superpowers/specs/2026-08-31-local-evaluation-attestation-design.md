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
`0700`; the Ed25519 private key is passphrase-encrypted PKCS8 at mode `0600`; and
the 32-byte raw public key is mode `0444`. Key reads use `O_NOFOLLOW`, require a
regular file with one link, perform a descriptor-pinned bounded read, and recheck
stable metadata. A passphrase is accepted only from an already-open numeric file
descriptor with `FD_CLOEXEC`, or interactively through `getpass` when both input
and controlling terminal are real TTYs. Plaintext passphrases in argv,
environment variables, stdin pipes, artifacts, logs, or child processes are
forbidden.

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
- one separately approved runner identity and the signed runner-approval ID and
  digest used for that execution;
- for approval, the source reference bundle and approval document digests.

The signature covers canonical RFC 8785 bytes. The ordinary content-addressed
bundle then includes the signature, avoiding a circular bundle-ID signature.

`run` and `baseline refresh` never open or receive a private key. They seal an
unsigned diagnostic execution with the complete digest-only transcript, runner
identity, runner approval, sandbox proof, and process-lifecycle evidence only
after the Adapter process group or namespace has been killed and reaped. A
separate post-run `execution attest` command does not import or start the Adapter
executable: it treats the executable and runner tree as untrusted files, safely
recomputes their identity, verifies the source bundle and runner approval, and
then signs a new `candidate_execution` or `reference_execution` bundle.

Injected handlers, fake executors, conformance runs, unapproved runners, and
unproven sandboxes cannot be signed. `baseline approve` first verifies an already
attested `reference_execution`, adds the approval, and re-signs the approved copy
as `reference_approval`; it never runs an Adapter.

## Qualification and configuration

`qualify-suite` receives only a trusted public key and its pinned digest. It
reopens all 49 source bundles and requires the same authority on one scanner
candidate execution, 24 capability candidate executions, and 24 approved
reference executions. It verifies signatures, covered bundle content, transcripts,
profiles, protocols, control-suite and packet-set bindings, runner version, exact
trial identities, and every runner approval before evaluating existing gates.
Candidate and reference tracks or roles may use different runner identities; the
aggregate receipt explicitly lists and binds the complete sorted set of runner
approval IDs and digests. All approvals must still chain to the single installation
authority.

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

Every outward capability request also replaces the internal stable evidence
anchor with a fresh random anchor ID. Adapter-visible payloads contain no stable
task, tree, fixture, cluster, packet, suite, evidence digest, or identity. The
host alone retains the random task/anchor-to-internal-evidence mapping and binds
the normalized response to the stable internal packet in the transcript.

## CLI changes

- `authority init --key-dir DIR` creates the encrypted installation key pair.
- `runner approve` computes, probes, and signs one immutable runner identity only
  after its probe subprocess has exited.
- `run` and `baseline refresh` accept a signed runner approval but never accept a
  private-key argument and always produce an unsigned diagnostic bundle.
- `execution attest` converts one eligible diagnostic bundle into a separately
  sealed execution-attested bundle without starting an Adapter.
- `baseline approve` requires an already attested reference execution and performs
  only the independent reference-approval signature.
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

## Security amendment: approved runner and sandbox boundary

This amendment supersedes any earlier wording that allowed `run` or
`baseline refresh` to load a private key or sign while an Adapter could be alive.

### Runner identity and explicit approval

An authorizing execution must use a strict `runner-identity-v1` containing:

- the resolved executable's descriptor-pinned byte digest and size;
- the complete immutable Adapter working-tree and Adapter-config digests;
- every additional read-only dependency-root digest;
- model and execution profile identities, protocol and host runner versions;
- the exact sandbox backend, rendered profile digest, and probe-version digest;
- only allowed environment-variable names, never secret values or their hashes.

All executable, configuration, tree, and dependency reads reject symlinks,
hardlinks, non-regular files, size overruns, and mutation during a descriptor-pinned
read. `runner approve` signs the canonical identity as `runner-approval-v1`; the
approval ID is the digest of the signed statement. A run verifies the approval
against the installation public key and recomputes the complete identity before
starting the Adapter. A changed binary, tree, config, model/execution identity,
sandbox profile, dependency, or authority fails closed.

The private key is loaded only after runner identity computation and sandbox
probing have completed and all probe subprocesses have exited. Rotation invalidates
every prior runner approval as well as execution, reference approval, aggregate
receipt, and configuration evidence.

### Mandatory authorizing sandbox

Authorizing execution uses an evaluation-specific, deny-default `AgentSandbox`
profile. It exposes only an opaque staged runner bundle, random writable work,
the opaque staged repository when applicable, necessary system runtime, and the
single configured model endpoint. Authority state, evaluation state, packaged
control suite, gold, fixtures, and every other host path remain inaccessible.

The platform probe must demonstrate denial of reading a specific gold file,
listing a gold/fixture/authority directory, reading the authority private key,
reading parent argv or equivalent process information (including macOS sysctl),
writing outside work, and connecting to a non-model endpoint. On macOS, explicit
deny rules for authority, gold, and fixture paths take precedence even when a
broader parent is otherwise read-only. Linux `--share-net`, the unsandboxed
fallback, a failed probe, or an unsupported platform is permanently diagnostic
and can never create authorizing lifecycle evidence.

Each Adapter invocation uses a private process group or PID namespace. Completion,
failure, cancellation, timeout, and protocol rejection all unconditionally kill
and reap the full group/namespace and drain bounded I/O. The sealed diagnostic
bundle records only normalized results, bounded telemetry, request/response
digests, the verified runner approval, and deterministic sandbox/lifecycle proof.
Raw requests, responses, prompts, repository content, credentials, passphrases,
and secrets are never persisted.

### Fail-closed fallback

External JSONL evaluation may still run for diagnostics when runner approval or
the mandatory sandbox is unavailable. Such evidence is marked diagnostic and no
post-run command may sign it. It may support protocol and metric inspection, but
it is permanently non-authorizing and the real-model qualification result is
`NOT_EVALUABLE`; it can never be promoted to `benchmark_qualified` by strong
ratios, copied signatures, a self-declared provenance field, or a test helper.
