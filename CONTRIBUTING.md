# Contributing

Thanks for helping make Roblox games harder to exploit. A few things keep this
project useful and keep it from getting pulled.

## The one hard rule: defensive only

This repo is defensive (see [SECURITY.md](SECURITY.md)). Contributions that build
or document offense — executors, anti-cheat bypasses, dupe recipes against games
you don't own, phishing/cookie tooling — will be closed. Explaining a mechanic so
developers can defend against it is welcome; shipping a copy-paste weapon is not.
The line: would this file work as-is to attack a game the author doesn't own? If
yes, it doesn't belong here.

## Good contributions

- **New `game-auditor` rules.** The highest-leverage contribution. A good rule has:
  a real failure scenario, a fixture in `tools/game-auditor/examples/`, a severity,
  and a `fix:` link into the handbook. Add an assertion to `test_audit.py`.
- **Aegis hardening.** Found a validation bypass, a limiter desync, or a leak? A
  failing test in `aegis/tests/spec.luau` plus the fix is ideal.
- **Handbook corrections.** Engine behavior changes. If something here is out of
  date or wrong, a PR with a source (Creator docs, a repro) is very welcome.

## Running the checks locally

```sh
# Aegis unit tests (needs the Luau CLI: https://github.com/luau-lang/luau/releases)
luau aegis/tests/spec.luau

# Auditor tests
python3 tools/game-auditor/test_audit.py

# Build the library (needs Rojo: https://rojo.space)
rojo build aegis/default.project.json -o Aegis.rbxm
```

The repo pins its toolchain in `aftman.toml` (`aftman install`): Rojo, Selene,
Wally, Lune, StyLua. Run `selene aegis/src` and `stylua --check aegis` before a PR
if you have them.

## Style

- Luau: `--!strict` where practical, StyLua formatting, descriptive names, and a
  header comment on each module explaining *why* it exists, not just what it does.
- Python: standard library only (the auditor must stay zero-dependency), type
  hints, no network calls.
- Prose: dense and honest. Say what a mitigation does **not** protect against.

## Reporting a security issue in Aegis or the auditor

Please don't open a public issue first — see [SECURITY.md](SECURITY.md) for private
disclosure.
