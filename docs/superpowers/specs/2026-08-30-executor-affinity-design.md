# Executor Affinity Design

**Implementation status:** Implemented in SQLite migration 4. Later migration 5 adds
the production Finding projection without changing the affinity contract or the
checksums/text of migrations 1 through 4.

## Goal

Prevent a coordinator process from executing a queued scan with a materially different execution recipe, while preserving compatible cross-process takeover and the scan's submitted resource budget.

## Architecture

Every executable configuration produces a versioned, canonical SHA-256 executor-affinity digest. The digest covers phase routing, referenced model and agent profiles, security settings that affect model execution, Semgrep identity including rule content, Deep policy, and bundled prompt/taxonomy/schema/rule resources. Scheduler settings, state paths, output policy, and resource limits are excluded because they do not define analysis behavior; the submitted resource budget remains separately authoritative.

Submission stores the digest on `scans`. Coordinators claim only queued rows whose digest exactly equals their executor's digest, applying FIFO ordering after the equality filter. Therefore an incompatible or legacy NULL row cannot block a later compatible row.

Migration 4 only adds the nullable affinity column and an index. Existing migration checksums remain unchanged. Legacy NULL rows fail closed: they remain queued and can be inspected or cancelled, are never claimed, and expose `executor_affinity_unavailable` through the query/status view.

At execution time, `build_in_process_executor` reconstructs `ResourceBudget` exclusively from the persisted scan context. Invalid persisted budget data fails before phase work begins. Current config limits do not alter a previously submitted scan.

## Tests

- Migration 3 to 4 preserves rows and gives old rows NULL affinity.
- Claiming filters affinity before FIFO ordering and skips incompatible/legacy queue heads.
- Same-affinity coordinators can take over across repository instances; different affinities cannot.
- Limits-only config changes preserve affinity while route/model/Semgrep/Deep changes alter it.
- A scan executes with its persisted four-dimensional budget, not the claimant's current limits.
