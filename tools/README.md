# Tools

Downloadable, runnable tools. All defensive, all for code and files **you own or
are authorized to inspect** (see [SECURITY.md](../SECURITY.md)).

## [game-auditor](game-auditor/)

A static security auditor that reads a `.rbxl`/`.rbxlx` place or a Rojo folder,
finds every remote handler, and follows each client-controlled argument to what it
reaches. Zero dependencies, offline, CI-ready (SARIF + a GitHub Action). See
[game-auditor/README.md](game-auditor/README.md).

```sh
python3 tools/game-auditor/audit.py MyGame.rbxl --surface
```

## Forensics: roblox-extractor

File-level inspection and rebuilding of Roblox place/model files you are authorized
to inspect — your own places, your own models, Creator Store assets whose license
permits it. It extracts scripts and asset references, produces a readable snapshot
and manifest, and can rebuild a byte-identical file when unchanged. It is **not** a
live-client dumper and cannot recover server-only code that was never sent to a
client — by design, and consistent with [chapter 0](../docs/handbook/00-threat-model.md).

`roblox-extractor` is a separate Rust project (MIT). Point it at a `.rbxl`/`.rbxlx`
you own:

```sh
rbx-extract inspect your-place.rbxlx
rbx-extract extract your-place.rbxlx --out exports/your-place
```

> Repo maintainers: it lives in the private `maxmoneycash/roblox-extractor` repo. If
> you're folding it in here, add it as a git submodule under `tools/roblox-extractor`
> or vendor its built binary — keep its own MIT license and README intact.

### Why forensics belongs in a *defensive* toolkit

Reading your own shipped place the way an attacker reads their client replica is
how you find what you accidentally left readable: secrets in a `LocalScript`,
answers in `ReplicatedStorage`, a backdoored free model you imported. Use it to
audit what actually shipped, not to copy games you don't own.
