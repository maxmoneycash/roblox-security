# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- **game-auditor rewritten as a data-flow analyzer (0.2.0).** The line-regex
  prototype hung on real projects (multi-megabyte single-line data modules) and
  could not tell validated handlers from vulnerable ones. The new engine has a
  linear-time Luau lexer, per-argument taint tracking through guards and
  assignments, call following across functions and `require`d modules, and reads
  binary `.rbxl`/`.rbxm` directly. Rules AE001-AE021. Adds `--surface`,
  `--suggest`, SARIF output, baselines, inline suppressions, and a GitHub Action.
  Tuned against four real game codebases (1,100+ scripts) for precision.

### Added
- **Aegis** server-authority anti-exploit library: `RemoteGuard`, `Validate`,
  `RateLimiter`, `Nonce`, `Movement`/`MovementMath`, `Detections`, `Log`. Wally +
  Rojo packaging; 87 unit tests under the Luau CLI; a Studio integration smoke test.
- **game-auditor** static analyzer (see Changed): 36 line-accurate regression
  expectations and 19 input/CLI tests.
- **Handbook**: eight chapters (threat model → scams) plus the audit checklist.
- CI (auditor tests, Aegis unit tests, Rojo build), contributor docs, issue/PR
  templates, and a Roblox-themed README hero + social card.

### Notes
- Scope is **defensive only** (see `SECURITY.md`). No offensive tooling is accepted.
- Nothing here is published to the Wally registry yet; install via Rojo build or
  source until `0.1.0` is tagged and published.
