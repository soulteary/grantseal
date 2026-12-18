# Security (English)

The authoritative security policy, trust boundaries, threat table, and
deployment checklist live in the root [`SECURITY.md`](../../SECURITY.md). The
architecture and verification order are in [`architecture.md`](./architecture.md).
Summary:

- Grantseal v2.0.0 signs with ML-DSA-65 by default. Default verification accepts all ML-DSA suites and the hybrid suite with both components valid. Ed25519 v2 requires explicit compatibility. See [signature selection](post-quantum.md) and [verification guide](v2-readiness.md).
- Distribute public keys and policy through trusted software updates. Never downgrade automatically. Reload lists after key or policy changes. Applications establish trust in custom revocation providers.
- Protect the [offline policy](offline-policy.md) and update the required list before expiry. Initialize `-revocation-state` once and protect both the signed list and its lock file against replacement or rollback. A fixed floor alone cannot remember later sequences.
- [Migration](migration.md) requires independent issuer approval and a current signed list. The CLI cannot establish the ledger's provenance or freshness. Signatures cannot prevent client replacement or inform disconnected devices of [key retirement](key-management.md).
- Signatures provide **origin authentication and integrity, not confidentiality** — payloads are readable, so never put secrets in them.
- Keep production signing keys on the issuer. External clients use `pkg/license` and trusted public keys. CI checks the release archive allowlist. The [v2 test seed](../../pkg/license/testdata/vectors/v2/README.md) is public and must never be trusted in production.
- `WithRollbackStore` enables detection of backward clock jumps for trials and subscriptions. The store uses an application-supplied HMAC key. A privileged user may extract an embedded key, delete state or restore a valid older snapshot.
- The default fingerprint scheme is v2. Preserve the original scheme for existing device bindings. Treat derived identifiers as linkable and provide a re-binding path.
- `inspect` enforces the signature policy and prints claims for diagnostics. Authorize with `verify` or `LoadAndValidate` and check feature and usage limits separately.
- No list is mandatory by default. `WithoutFreshness` skips load-time freshness checks only. Schema, structure, pins and configured replay state still apply. `WithRequiredRevocation` requires a verified schema 2 list and enforces its ID, sequence floor and `issued_at <= now < expires_at` on every use, including lifetime licenses.
- The revocation state store is a **single-process writer**: `FileRevocationStateStore` coordinates in-process instances via a per-path lock but takes no OS file lock, so it is not safe against concurrent writers in separate processes. Deploy one of three shapes — (1) a **single writer process** using the file store (optionally `NewFileRevocationStateStoreExclusive`, which fails closed on an in-process duplicate writer and is released by `Close`), (2) a **custom atomic backend** (SQLite/Redis/RDBMS with cross-process serializable compare-and-set) for multi-process/multi-instance writers, or (3) **read-only replicas plus a single writer**. The in-process guardrail cannot detect a second OS process; see the root [`SECURITY.md`](../../SECURITY.md#revocation-state-store-concurrency--deployment).
- `Manager.CachedResult()` is diagnostic history. A time-bounded entry is unavailable on clock error. Re-run `Validate` or `LoadAndValidate` for every decision and deny access on any error.
- Offline licensing raises forgery/tamper cost; it is **not** uncrackable — pair with server-side checks for high-value assets.
