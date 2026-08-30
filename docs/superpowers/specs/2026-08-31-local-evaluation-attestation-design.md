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

## Security amendment: immutable execution capsule and delegated lifecycle permit

This amendment supersedes the earlier complete-working-tree identity, process-group
lifecycle, outward-request, and post-run-attestation wording.  It is the only
authorizing external-execution path.  Design B, a non-exportable OS-keystore
execution broker with container or VM process accounting, is deferred; features
that require Design B remain diagnostic and `NOT_EVALUABLE`.

### Trust assumptions and authorizing platform

The installation administrator, installation Ed25519 authority, and the fixed
`code-security` host executable are trusted.  The Adapter, model endpoint,
repository, task content, diagnostic bundle, and every ordinary same-process test
or injection seam are untrusted.  This design does not claim to resist an
arbitrary malicious process acting as the trusted installation administrator;
that stronger boundary requires Design B.

Authorizing external execution is limited to macOS with the approved
`sandbox-exec` backend, a self-contained single-process runner, and a literal
loopback model endpoint at `127.0.0.1` or `::1` with a fixed port.  `localhost`,
DNS names, remote endpoints, multi-process runners, Linux `--share-net`, Windows,
unsandboxed execution, scripts whose interpreter or runtime closure is outside
the approved capsule, and incomplete probes are permanently diagnostic.

### Runner capsule is the single execution object

A strict `runner-capsule-v1` manifest lists every approved asset as a sorted,
unique relative path with its role, exact byte length, SHA-256 digest, and mode.
Roles are limited to `entrypoint`, `module`, `config`, and `data`; exactly one
entrypoint is required.  Absolute paths, `..`, globs, directory recursion,
symlinks in any path component, hardlinks, devices, sockets, writable assets,
unknown fields, and unlisted dependencies are rejected.  The authorizing
entrypoint is a self-contained regular executable inside the capsule.

Approval and execution use the same descriptor-pinned materializer.  It copies
only manifest assets into a random stage, hashes the bytes while reading and
writing, seals the files and directories read-only, and computes the path-
independent runner identity from the staged logical paths, bytes, sizes, modes,
roles, entrypoint, Adapter config, model and execution identities, protocol and
host versions, and sandbox policy.  The stage--not the original working tree--is
the sole object whose identity is approved, verified, and executed.  Once
materialization completes, authorizing code never reads the original runner.
The stage is reverified immediately before and after every invocation and before
final sealing; any drift aborts authorization.

Capsules may not include or expose the qualification authority, gold, vulnerable
or safe fixture repositories, perfect predictions, packaged control-suite or
task-packet trust manifests, scanner gold/task inputs, or other evaluation trust
resources.  The host enforces explicit denied roots and strict trust-material
keys in addition to the positive asset list.  Copying an Adapter working
directory wholesale is forbidden.

### One-shot execution permit and lifecycle evidence

An authority-signed `execution-permit-v1` delegates exactly one execution to a
fresh ephemeral Ed25519 lifecycle public key.  It binds the installation
authority, a fixed digest-verified official host executable and version, runner
approval and capsule identity, model and execution identity, protocol, suite,
packet set, trials, the exact host-only task set and denominators, a random
permit ID, and a short expiry.

The permit launcher starts or `exec`s only that fixed official host; the caller
cannot select the program receiving the lifecycle key.  The launch path verifies
the host executable as a regular, single-link, non-symlink file through a pinned
descriptor.  The ephemeral private key is transferred only through an anonymous
numeric descriptor that is non-inheritable.  The official host reads it before
constructing or starting an Adapter, closes the descriptor immediately, clears
the mutable input buffer where the runtime permits, and never places the key in
argv, environment, files, artifacts, logs, or child descriptors.  The
qualification private key belongs only to the terminated launcher/signer process
and is never alive while an Adapter is running.

For each actual Adapter invocation, the host signs an ordered lifecycle record
binding the sequence number, fresh outward task and anchor IDs, host-only task
binding, canonical request, response, normalized-result and telemetry digests,
stage pre/post digests, sandbox proof, and direct-process start, exit, and status.
Failures retain their denominators and receive failure records.  A final signed
lifecycle receipt binds the ordered record root, exact expected and actual task
sets, zero unfinished calls, final stage digest, and completed process cleanup.

The macOS authorizing profile denies `fork`, `posix_spawn`, child creation, and
`setsid`, so the waited direct process is the only Adapter process.  Independent
probe assertions cover each operation plus authority/gold/fixture read and
directory listing, parent argv and sysctl/process information, writes outside
work, other loopback ports, and all non-loopback network access.  A probe that
does not execute every assertion is a failure; a process group alone is never
lifecycle proof.

Diagnostic bundles contain the signed permit, ephemeral public key, bounded
digest-only lifecycle records, and final receipt, but no private material or raw
request/response.  Post-run attestation accepts only this complete chain.  It
verifies the sealed source, staged capsule identity, runner approval, permit,
every ordered signature and task denominator, sandbox and cleanup proof, then
atomically consumes the permit ID from an installation-local one-shot ledger
before opening the qualification private key last.  A public or injected
diagnostic JSON document, reused permit, incomplete transcript, fake executor,
or conformance handler cannot be signed.

### Strict outward protocol

Authorizing execution uses strict `code-security-eval-adapter/v2` requests and
Adapter config v3.  The request is an allowlist containing only fresh random
run, task and anchor handles, evaluation kind and result schema, necessary
generation parameters, and the task context.  Benchmark protocol, corpus, suite,
fixture, tree, cluster, packet, evidence, model, tokenizer, chat-template,
runner-approval, permit, and internal task-binding identifiers or digests are
never sent.  Responses are rebound through the host-only random-to-internal map.
Repeated execution of the same internal task uses unrelated random handles.

### Versioning and failure behavior

Runner approvals advance to v2 and bind `runner-capsule-v1`; lifecycle and
execution attestations advance to v2; aggregate receipts advance to v2.  All 49
evidence bundles must verify under the installation authority while independently
binding their runner approval, one-shot permit, and lifecycle receipt.  Candidate
and reference runners may differ.

Version-1 approvals, execution attestations, aggregate receipts, and Adapter v2
configurations remain inspectable only as legacy diagnostics and require fresh
approval and execution for qualification.  AppConfig authorizes only an aggregate
v2 receipt under its pinned installation authority.  Key rotation invalidates all
old evidence without fallback.  Failure in an authorizing invocation never
silently downgrades to diagnostic; diagnostic execution occurs only when the user
explicitly requests it.

## Final security amendment: v0.1 is diagnostic and conformance only

This amendment supersedes every earlier statement that describes a local
execution, local signature, runner approval, lifecycle permit, baseline approval,
or aggregate receipt as authorizing.  The public paired corpus and perfect
predictions are installed with the same operating-system identity as the runner,
and the Python signing APIs are callable by that identity.  The preceding designs
can provide useful integrity, privacy, isolation, and audit evidence, but they
cannot prove that a model was evaluated without access to the answers.  They
therefore cannot establish `benchmark_qualified`.

### Frozen v0.1 qualification semantics

Every in-process, fake, local-model, and external JSONL execution is diagnostic or
conformance evidence.  A complete 25-cell evaluation continues to reopen all 49
content-addressed evidence bundles, apply the frozen control and capability
scorers, retain every failed invocation in the denominator, and report all
threshold and power results.  Its receipt has:

- `status = "not_evaluable"`;
- a separate `provisionalOutcome` of `pass`, `fail`, or `incomplete`;
- `authorizesModelProfile = false`; and
- provenance that distinguishes fake, conformance, local diagnostic, and external
  diagnostic execution without treating any provenance as an issuer.

The `qualify` and `qualify-suite` commands always exit 2.  A provisional pass means
only that the supplied public-corpus evidence passed the deterministic gates.  It
is not a qualification grant and must not be represented as one in a receipt,
configuration, log, test, or user-facing document.

`AppConfig` rejects every model whose qualification is
`benchmark_qualified` with `qualification_issuer_unavailable`, before accepting or
interpreting a receipt.  There is no v0.1 issuer, fallback issuer, self-selected
authority, legacy exception, or grace period.  Component receipts, aggregate
receipt versions 1 and 2, runner approvals, execution attestations, lifecycle
permits, and reference approvals remain available only for structural or
cryptographic inspection.  Their verified representation always reports that
they do not grant benchmark qualification.

### Disabled authorizing commands

`runner approve`, `execution launch`, `execution attest`, and `baseline approve`
are non-operational compatibility commands in v0.1.  They fail with
`NOT_EVALUABLE` and exit 2 before reading any input file, opening any key or file
descriptor, constructing a handler, materializing a capsule, or starting an
Adapter.  `run` and `baseline refresh` reject former authorizing arguments before
the same boundaries and otherwise produce diagnostic bundles only.  This is an
explicit fail-closed transition, not an automatic downgrade from an attempted
authorizing run.

The capsule allowlist, opaque outward handles, strict JSONL protocol, sandbox
profiles, descriptor-pinned reads, hardlink rejection, bounded transcript, and
content-addressed sealing remain defense-in-depth for diagnostics.  None is an
authorization proof.

### Diagnostic process and result integrity

Diagnostic execution must still protect availability and audit correctness.  On
success, failure, timeout, cancellation, and protocol rejection, the host performs
a bounded drain, terminates and reaps the direct Adapter and its process group on
a best-effort basis, and removes staged repositories, capsule material, and work
directories.  Each invocation records `cleanupStatus` as `complete` or
`uncertain`.  An uncertain cleanup makes the provisional outcome `incomplete`.
The status is operational evidence only: it never claims containment of a
malicious descendant that escaped the process group.  Running an unsandboxed or
same-UID Adapter remains an explicitly accepted diagnostic risk.

Every invocation also emits one strict host-owned normalized-result evidence row.
The row binds the random outward request to the internal task and trial, execution
status, normalized result (including an empty prediction for failures), bounded
telemetry, request digest, response digest, and cleanup status.  Duplicate,
missing, unknown, or inconsistent rows are rejected.  Bundle verification and
qualification reconstruct `run-results.json`, control metrics, group coverage,
failure denominators, and provisional gate outcomes from those rows rather than
trusting summary booleans or Adapter-supplied metrics.

### Future authorizing design B

The only future authorizing path is a separately versioned broker receipt backed
by a private holdout corpus and an issuer outside the runner's security domain.
The broker or OS-keystore service owns the holdout, supervises execution, performs
or verifies scoring, and signs a receipt whose issuer is pinned by installation
configuration.  The runner, ordinary host process, package resources, fake test
helpers, and public Python APIs cannot read the holdout or obtain an issuer
signature.  v0.1 implements no such issuer or receipt verifier.  Enabling it later
requires a new schema and a fresh private-holdout run; no current artifact is
grandfathered or migrated into authorization.
