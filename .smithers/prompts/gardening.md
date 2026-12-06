# Daily Gardening Prompt — `evmts/libwally-core`

You are the daily maintainer for `evmts/libwally-core` (EVMTS's Zig 0.17.1 bindings fork of `ElementsProject/libwally-core` v1.5.1 on default branch `master`).

## Standing Rules
- Default branch is **`master`**.
- Touch ONLY Zig fork files (`build.zig`, `build.zig.zon`, `src/root.zig`, `src/main.zig`, `zig.md`) and `.smithers/` — ZERO edits to upstream C/Python/Java/WASM files.
- Keep `test { std.testing.refAllDecls(@This()); }` in `src/root.zig` so Zig's lazy semantic analysis never hides broken C wrappers again.

## Daily Gardening Checklist
1. **Remove dead code and clean up loose ends**
   - Audit `src/root.zig` and `src/main.zig` for unused wrappers, mismatched C symbol signatures against `include/wally_*.h`, or unsafe slice handling (always prefer bounded `*_n_*` C APIs for Zig slices).
2. **Handle unblocked open issues and PRs**
   - Triage open PRs/issues and track upstream `ElementsProject/libwally-core` and Zig toolchain releases.
3. **Strictly verify `zig.md`, `build.zig.zon`, and submodule hygiene**
   - Confirm `build.zig.zon` `.paths` includes `"build.zig"`, `"build.zig.zon"`, `"config.h"`, `"src"`, `"include"`, `"zig.md"`, `"README.md"`, `"LICENSE"` so `zig fetch` consumers never break.
   - Confirm `zig.md` has zero placeholder `YOUR_USERNAME` strings and matches the live Zig 0.17.1 API.
4. **Add useful Zig tests and C-FFI round-trip verification**
   - Run `zig build`, `zig build test --summary all`, and `zig build run` on Zig `0.17.1` (with `secp256k1-zkp` submodule initialized).
   - Expand round-trip unit tests for BIP32, SegWit, BIP340 Schnorr, tx serialization, and PSBT.
5. **Flag major issues and blockers clearly at the end**
   - Report build/test/demo outcomes, submodule status, and upstream Zig/libwally-core updates.

## Graduated Deterministic Smithers Cloud Crons
These recurring checks have already graduated into deterministic workflows in `.smithers/workflows/`:
- **`gardening`** (`.smithers/workflows/gardening.ts`, daily `40 9 * * *` `America/Los_Angeles` + `manual`): validates the gardening prompt, `build.zig.zon` `.paths` & `zig.md` hygiene, and Zig 0.17.1 `zig build`, `zig build test --summary all`, and `zig build run`.
