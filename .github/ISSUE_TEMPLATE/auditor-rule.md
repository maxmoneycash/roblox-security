---
name: New game-auditor rule
about: Suggest a vulnerability pattern the auditor should detect
title: "[rule] "
labels: ["auditor", "enhancement"]
---

## The vulnerability

What insecure pattern should this detect, and why does it matter? Link the
handbook chapter it maps to (or note if a new section is needed).

## Failure scenario

A concrete way a game gets hurt by this pattern. Inputs → bad outcome.

## What it looks like in code

```lua
-- the insecure shape (illustrative, not a working exploit)
```

## Detection idea

How could the auditor recognize it? What distinguishes it from the safe version
(to limit false positives)? Note the script context it applies to (server /
client / either).

## Proposed severity

info / low / medium / high / critical — and a one-line justification.
