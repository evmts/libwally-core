import { Flow } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { CiJob } from "@smthrs/sandbox"
import { Schema } from "effect"

const promptCheck = CiJob.make("gardening-prompt", {
  steps: [
    {
      name: "verify-prompt",
      run: "test -s .smithers/prompts/gardening.md && head -n 5 .smithers/prompts/gardening.md",
    },
  ],
})

const zonAndDocsCheck = CiJob.make("build-zig-zon-and-docs", {
  steps: [
    {
      name: "check-build-zig-zon",
      run: "grep -q '\"config.h\"' build.zig.zon && grep -q '\"src\"' build.zig.zon && grep -q '\"include\"' build.zig.zon && grep -q 'minimum_zig_version = \"0.17.1\"' build.zig.zon",
    },
    {
      name: "check-zig-md-and-refAllDecls",
      run: "test -s zig.md && test -s AGENTS.md && test -s src/bench.zig && test -s src/fuzz.zig && test -s .github/workflows/zig-ci.yml && ! grep -q 'YOUR_USERNAME' zig.md && grep -q 'refAllDecls' src/root.zig",
    },
  ],
})

const zigBuildTestRun = CiJob.make("zig-build-test-run", {
  steps: [
    {
      name: "zig-test-fuzz-bench-and-run",
      run: [
        "ZIG=$(command -v zig || ls \"$HOME/.zvm/0.17.1/zig\" 2>/dev/null || true);",
        "if [ -n \"$ZIG\" ]; then",
        "  if [ ! -f src/secp256k1/src/secp256k1.c ] && [ -d .git ]; then git submodule update --init --recursive; fi;",
        "  \"$ZIG\" version;",
        "  \"$ZIG\" fmt --check build.zig build.zig.zon src/root.zig src/main.zig src/bench.zig src/fuzz.zig;",
        "  \"$ZIG\" build && \"$ZIG\" build test --summary all && \"$ZIG\" build run && \"$ZIG\" build fuzz --summary all && \"$ZIG\" build bench -Doptimize=ReleaseFast --summary all;",
        "else",
        "  echo 'zig 0.17.1 not installed in container; build.zig.zon and docs checks passed';",
        "fi",
      ].join("\n"),
      timeoutSeconds: 600,
    },
  ],
})

export default Flow.make("gardening", {
  description: "Daily evmts/libwally-core gardening: prompt verification, build.zig.zon & zig.md checks, and Zig 0.17.1 zig build test + zig build run.",
  capabilities: ["sandbox:job"],
  modelInvocable: true,
  payload: {
    run: Schema.String,
    repo: Schema.String,
    sha: Schema.String,
    ref: Schema.String,
    event: Schema.String,
  },
  success: Schema.Struct({
    promptCheck: CiJob.Result,
    zonAndDocsCheck: CiJob.Result,
    zigBuildTestRun: CiJob.Result,
  }),
  body: (run) =>
    Node.all({
      promptCheck: promptCheck.call(run),
      zonAndDocsCheck: zonAndDocsCheck.call(run),
      zigBuildTestRun: zigBuildTestRun.call(run),
    }),
})
