# DN Hydrology

A reviewable source slice of DreamNet's GitLake, GitPool and GitRiver mechanics.
Version:0.1.0-review.20261024. This is local source prepared for collaboration,
not a hosted database, a running agent network or a public production release.

## What Is Included

- GitLake: compact records/manifests with source and evidence digests, failures,
  contradictions, retention policy and explicit visibility.
- GitRiver: validated record changes and consumer-acknowledgment lineage.
- GitPool: a local SQLite index over records and optional local Git history.
- Portable storage: content-addressed bulk objects outside Git, bounded streamed
  file hashing, local vault readback and explicit hardlink limitations.
- WorkEvidence: source/output/policy/rights/recipient/expiry bindings and parent
  resolution so stale, missing or revoked ancestry blocks reuse.

The folder layout intentionally retains source import paths from the monorepo.
These are snapshots of existing modules, not a rewrite with a new ledger.
source-manifest.json lists original paths and hashes; REVIEW_RESULTS.json and
review.tap retain the extracted test result. Hashes prove byte matches only.
Two pre-existing trailing-whitespace comments in SourceAdapter.ts and
KnowledgeClasses.ts are preserved so shared source remains byte-identical.
The review repo's .gitattributes disables automatic line-ending conversion so
Windows checkout settings cannot silently change the recorded source hashes.

## Start Here, Primo

Read the source manifest, this README and the tests before proposing integration.
Report what overlaps your existing versioning, memory, task/handoff and review
systems. Select one compatible adapter or squad experiment; do not install the
whole DreamNet stack or replace a working system based on names alone.

Tested locally with Node26.7.0, zod3.25.76, tsx4.20.6 and installed Git.
Node's built-in node:sqlite is required. No dependencies are vendored.

If these dependencies are already installed and available:

```sh
npm test
npm run demo
```

On a fresh clone, inspect package.json and arrange dependencies under your own
owner-approved policy first. No install, provider call or cloud service is
required to READ the repo. A fresh-machine dependency installation has NOT been
tested by the preparer. The preparation used existing local dependency caches;
there is no lockfile or claim of a reproducible clean-room npm install yet.

The demo compiles a synthetic PRIVATE record entirely in memory. The tests use
temporary local vaults/SQLite files and Git repositories, then clean their own
fixtures. No test needs our live databases, credentials or teaching runtime.

## Boundaries

No credentials, .env files, messages, customer records, retained private lessons,
runtime databases, model weights, media, production config or monorepo Git
history are included. Do not add those artifacts when creating a remote.

Consumer acknowledgments are not proof of remote delivery or learned behavior.
A verification callback is a host trust boundary, not a signature verifier by
itself. Shapes, digests and tests do not establish truth, permission or admission.
All authority/execution/remote-delivery flags remain false. This slice has no
public server, inference brain, signer, payment or agent-launching integration.

Never mirror a private repository or catalog real evidence merely to try the
demo. Those library operations require explicit paths and separate permission.
Local mirrors can contain the FULL history of the repository you supply.
Same-volume hardlinks save duplicate bytes but are NOT write isolation.
SQLite access and caller-supplied tenant filters are not a multi-user security
boundary; untrusted tenants need an authenticated host and access enforcement.
Portable batch preflight and file hashing are not a universal transactional,
distributed exactly-once, adversarial-filesystem or backup guarantee.

SourceAdapter.ts is included for dependency closure; its broader mock adapter
classes and declared proof labels are NOT qualified live connector bindings.
The full MRI engine, broader all-domain tests and full DreamNet runtime are not
included. This is a selected hydrology test scope, not full platform parity.

## Publication And Review

The initial repository is LOCAL with no remote. The existing DreamNet GitHub
repository is private; no new invitation, access grant or public disclosure is
implied. Review the file list and license before choosing a remote/visibility.
package.json private=true prevents accidental npm publication; it does not set
GitHub visibility. No Actions workflows or deployment config are included.

Argon/Verity/Primo: return exact commit/source hashes, actual test results,
limitations and one proposed integration. Reading a report is not independent
test execution. No new charges, credentials, production edits or live teaching
changes are authorized by this handoff. Apache-2.0 license is retained from the
source repository; no new legal or ownership clearance is claimed.
