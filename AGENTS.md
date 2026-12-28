# AGENTS.md — evmts/libwally-core

Zig `0.17.1+` package fork of [ElementsProject/libwally-core](https://github.com/ElementsProject/libwally-core) exposing thin, idiomatic Zig bindings (`src/root.zig`), C amalgamation build (`build.zig`), benchmarks, fuzz/property verification, and Zig CI.

## Version Control & Fork Discipline

- **VCS**: Use **Jujutsu (`jj`)** rather than invoking `git` directly.
- **Default branch**: `master` (tracks upstream branch naming).
- **Upstream boundary (STRICT)**:
  - **DO NOT** modify upstream C sources, headers, autotools, Python, or CMake files (`include/`, `src/*.c`, `src/ccan/`, `src/amalgamation/`, `configure.ac`, `Makefile.am`, `setup.py`, `src/secp256k1`).
  - Keep all fork additions isolated to Zig packaging, bindings, tests, docs, and CI:
    - `build.zig`, `build.zig.zon`, `config.h`
    - `src/root.zig`, `src/main.zig`, `src/docs_test.zig`, `src/bench.zig`, `src/fuzz.zig`
    - `zig.md`, `AGENTS.md`
    - `.github/workflows/zig-ci.yml`
    - `.smithers/`
- **Git submodule (`src/secp256k1`)**:
  - `src/secp256k1` is a gitlink to `BlockstreamResearch/secp256k1-zkp`.
  - GitHub Actions checks it out with `submodules: recursive`.
  - Because `jj` ignores git submodules, never commit files inside `src/secp256k1` or overwrite its gitlink entry.

## Toolchain & Packaging Rules

- **Minimum Zig version**: `0.17.1` (declared in `build.zig.zon`).
- Uses `b.addTranslateC` in `build.zig` because Zig `0.17` removed `@cImport`.
- `build.zig.zon` `.paths` must continue listing `"build.zig"`, `"build.zig.zon"`, `"config.h"`, `"src"`, `"include"`, `"zig.md"`, `"README.md"`, and `"LICENSE"`.
- Keep `std.testing.refAllDecls(@This())` in `src/root.zig` so every public wrapper declaration is type-checked under Zig's lazy analysis.

## Verification Commands

Run all checks before pushing:

```sh
zig fmt --check build.zig build.zig.zon src/root.zig src/main.zig src/docs_test.zig src/bench.zig src/fuzz.zig
zig build --summary all
zig build test --summary all
zig build run --summary all
zig build fuzz --summary all
zig build bench -Doptimize=ReleaseFast --summary all
```

`src/docs_test.zig` runs the `zig.md` examples. Change an example in both files. When a test listed in
`.smithers/doc-tests.json` changes, update `zig.md` in the same commit; the documentation workflow
fails otherwise.

## Coding & Safety Conventions

- Convert all `libwally-core` C return codes (`WALLY_OK`, `WALLY_EINVAL`, `WALLY_ENOMEM`, `WALLY_ERROR`) through `checkError()` into `WallyError`.
- Always pair `wally` string/key/tx/psbt allocations (`bip39MnemonicFromBytes`, `bip32KeyToAddress`, `addrSegwitFromBytes`, `base58FromBytes`, `bip32KeyFromSeedAlloc`, `txInit`, `psbtInitAlloc`, `psbtFromBytes`) with `defer` cleanup (`freeString`, `bip32KeyFree`, `txFree`, `psbtFree`).
- Wipe sensitive key buffers with `wally.bzero()` where appropriate.
- Never weaken malformed-input fuzz checks or checksum corruption assertions in `src/fuzz.zig`.
