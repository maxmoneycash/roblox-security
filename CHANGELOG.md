# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Aegis** server-authority anti-exploit library: `RemoteGuard`, `Validate`,
  `RateLimiter`, `Nonce`, `Movement`/`MovementMath`, `Detections`, `Log`. Wally +
  Rojo packaging; 87 unit tests under the Luau CLI; a Studio integration smoke test.
- **game-auditor** static scanner (Rojo tree or `.rbxlx`), rules **AE001–AE011**,
  with client/server context inference and handbook links. 17 tests.
- **Handbook**: eight chapters (threat model → scams) plus the audit checklist.
- CI (auditor tests, Aegis unit tests, Rojo build), contributor docs, issue/PR
  templates, and a Roblox-themed README hero + social card.

### Notes
- Scope is **defensive only** (see `SECURITY.md`). No offensive tooling is accepted.
- Nothing here is published to the Wally registry yet; install via Rojo build or
  source until `0.1.0` is tagged and published.
