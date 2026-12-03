# Copperplate Engraving Art System

[English](../README.md) · [Português (PT-BR)](../README.pt-BR.md)

Borderless copperplate engraving cover and five bilingual (`en` and `pt-BR`) SVG vignettes for `README.md` and `README.pt-BR.md`. Every SVG is generated deterministically in code with outlined EB Garamond glyph paths, line-tone `<pattern>` hatching, and no flat fills except page-matched paper knockouts.

Do not edit generated `.svg` or `.webp` cuts by hand. Update `docs/art/generator/src/strings/*.json`, plate geometry, or `cover/source.webp` and rebuild.

## Cover

The top README cover (`docs/art/cover/source.webp`) is a copperplate engraving showing a cryogenic quantum chandelier firing a terracotta laser beam that cracks a classical mechanical padlock on a steel rail before stopping dead in a terracotta starburst against a faceted crystalline lattice shield, leaving the vault plate behind untouched.

[`generator/src/cover.js`](generator/src/cover.js) separates ink and terracotta accent per pixel and repaints both onto `#ffffff` (GitHub light) and `#0d1117` (GitHub dark), outputting desktop (`1800px`) and phone (`900px`) WebP cuts. Provenance and prompt are recorded in [`cover/prompt.txt`](cover/prompt.txt).

| Files | Width | Use |
|---|---|---|
| `cover/cover-{light,dark}.webp` | 1800 px | Wide screens |
| `cover/cover-phone-{light,dark}.webp` | 900 px | Screens up to 600 px |

## Borderless Vignettes

Each vignette has a transparent background, a desktop cut, a phone cut (`-phone`, 720 px wide with >= 32 px readable text), light and dark themes (`#ffffff` / `#0d1117` knockouts), and English (`docs/art/`) plus Brazilian Portuguese (`docs/art/pt-BR/`) builds.

| Section | Files | Desktop | Phone Cut | Source of Truth |
|---|---|---|---|---|
| Deterministic PQC sensor | `v-deterministic-{light,dark}.svg` | 1280 x 400 | 720 px | [`cmd/pqc/main.go`](../../cmd/pqc/main.go) |
| Quickstart | `v-quickstart-{light,dark}.svg` | 1280 x 400 | 720 px | Real output on `examples/before` |
| What the sensor catches | `v-catches-{light,dark}.svg` | 1280 x 400 | 720 px | [`internal/rules/rules.go`](../../internal/rules/rules.go) |
| Install everywhere | `v-install-{light,dark}.svg` | 1280 x 424 | 720 px | [`skills/`](../../skills/) & [`AGENTS.md`](../../AGENTS.md) |
| Guardrails | `v-guardrails-{light,dark}.svg` | 1280 x 446 | 720 px | [`rules/crypto-agility-guard.md`](../../rules/crypto-agility-guard.md) |

## Palette & Typography

- **Light (bare on GitHub):** paper `#ffffff`, ink `#1d1a16`, terracotta accent `#bf502b` (darkened for contrast; `#d97757` on the textless cover).
- **Dark (bare on GitHub):** paper `#0d1117`, ink `#e9e2d0`, terracotta accent `#d97757`, stroke weight `0.9`.
- **Typography:** EB Garamond (`@fontsource/eb-garamond`, SIL Open Font License 1.1, [`generator/fonts/OFL-EB-Garamond.txt`](generator/fonts/OFL-EB-Garamond.txt)), converted to SVG `<path>` outlines via `opentype.js` so GitHub `<img>` tags render identically without external web fonts.

## Rebuild

Requires Node 18+, `rsvg-convert`, and `cwebp` on `PATH`:

```bash
npm --prefix docs/art/generator ci
npm --prefix docs/art/generator run build
npm --prefix docs/art/generator run cover
```

## Credits

- **Visual system:** Inspired by the copperplate engraving system in [tiagovilasboas/ai-code-review](https://github.com/tiagovilasboas/ai-code-review) by Tiago Vilas Boas.
- **Typography:** EB Garamond, Copyright 2017 The EB Garamond Project Authors, under SIL Open Font License 1.1.
