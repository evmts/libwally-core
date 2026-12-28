const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Build the libwally-core C library as a static library
    const libwally = b.addLibrary(.{
        .name = "wallycore",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
        }),
        .linkage = .static,
    });

    // Use the amalgamation build (single combined.c file)
    libwally.root_module.addCSourceFile(.{
        .file = b.path("src/amalgamation/combined.c"),
        .flags = &.{
            "-DBUILD_ELEMENTS", // Enable Elements/Liquid support
            "-DUSE_ECMULT_STATIC_PRECOMPUTATION",
            "-DECMULT_WINDOW_SIZE=15",
            "-DWALLY_CORE_BUILD",
            "-std=c99",
            "-Wno-unused-function",
            "-fno-sanitize=undefined", // Disable UBSan to avoid runtime dependencies
            "-fPIC", // Required for shared libraries on Linux
        },
    });

    // Add include directories
    libwally.root_module.addIncludePath(b.path(".")); // Root dir for secp256k1 includes
    libwally.root_module.addIncludePath(b.path("include"));
    libwally.root_module.addIncludePath(b.path("src"));
    libwally.root_module.addIncludePath(b.path("src/ccan"));
    libwally.root_module.addIncludePath(b.path("src/secp256k1"));
    libwally.root_module.addIncludePath(b.path("src/secp256k1/include"));

    // Link system libraries
    libwally.root_module.link_libc = true;

    // Install the library
    b.installArtifact(libwally);

    // Translate C headers via translate-c (Zig 0.17 removed @cImport)
    const wf = b.addWriteFiles();
    const wally_header = wf.add("wally_all.h",
        \\#include "wally_core.h"
        \\#include "wally_address.h"
        \\#include "wally_anti_exfil.h"
        \\#include "wally_bip32.h"
        \\#include "wally_bip38.h"
        \\#include "wally_bip39.h"
        \\#include "wally_bip85.h"
        \\#include "wally_coinselection.h"
        \\#include "wally_crypto.h"
        \\#include "wally_descriptor.h"
        \\#include "wally_elements.h"
        \\#include "wally_map.h"
        \\#include "wally_psbt.h"
        \\#include "wally_script.h"
        \\#include "wally_symmetric.h"
        \\#include "wally_transaction.h"
        \\
    );
    const wally_c = b.addTranslateC(.{
        .root_source_file = wally_header,
        .target = target,
        .optimize = optimize,
    });
    wally_c.addIncludePath(b.path("."));
    wally_c.addIncludePath(b.path("include"));
    wally_c.addIncludePath(b.path("src"));
    wally_c.addIncludePath(b.path("src/ccan"));
    wally_c.addIncludePath(b.path("src/secp256k1"));
    wally_c.addIncludePath(b.path("src/secp256k1/include"));

    // Create the Zig wrapper module
    const mod = b.addModule("libwally_core", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "wally_c", .module = wally_c.createModule() },
        },
    });

    // Link the C library to the module
    mod.linkLibrary(libwally);

    // Add include paths to the module for C headers
    mod.addIncludePath(b.path("."));
    mod.addIncludePath(b.path("include"));
    mod.addIncludePath(b.path("src"));
    mod.addIncludePath(b.path("src/ccan"));
    mod.addIncludePath(b.path("src/secp256k1"));
    mod.addIncludePath(b.path("src/secp256k1/include"));

    // Example executable (invoked via `zig build run`)
    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libwally_core", .module = mod },
        },
    });
    const exe = b.addExecutable(.{
        .name = "libwally_core_demo",
        .root_module = exe_mod,
    });

    const run_step = b.step("run", "Run the example demo");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    // Test infrastructure
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const exe_tests = b.addTest(.{
        .root_module = exe_mod,
    });
    const run_exe_tests = b.addRunArtifact(exe_tests);

    // Runs the zig.md examples
    const docs_mod = b.createModule(.{
        .root_source_file = b.path("src/docs_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libwally_core", .module = mod },
        },
    });
    docs_mod.addAnonymousImport("zig.md", .{ .root_source_file = b.path("zig.md") });
    const docs_tests = b.addTest(.{
        .root_module = docs_mod,
    });

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);
    test_step.dependOn(&b.addRunArtifact(docs_tests).step);

    // Benchmark executable (invoked via `zig build bench`)
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("src/bench.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "libwally_core", .module = mod },
        },
    });
    const bench_exe = b.addExecutable(.{
        .name = "libwally_core_bench",
        .root_module = bench_mod,
    });
    const bench_step = b.step("bench", "Run hex, BIP32, SegWit, and BIP340 Schnorr benchmarks");
    bench_step.dependOn(&b.addRunArtifact(bench_exe).step);

    // Fuzz & property verification suite (invoked via `zig build fuzz`)
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "libwally_core", .module = mod },
        },
    });
    const fuzz_tests = b.addTest(.{
        .root_module = fuzz_mod,
    });
    const fuzz_step = b.step("fuzz", "Run hex, Base58, SegWit, BIP32, BIP340, and PSBT fuzz tests");
    fuzz_step.dependOn(&b.addRunArtifact(fuzz_tests).step);
}
