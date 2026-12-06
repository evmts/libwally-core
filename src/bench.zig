const std = @import("std");
const builtin = @import("builtin");
const wally = @import("libwally_core");

fn nowNs() u64 {
    var ts: std.c.timespec = undefined;
    if (std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts) != 0) @panic("clock_gettime failed");
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

const BenchStats = struct {
    name: []const u8,
    p50_ns: f64,
    p95_ns: f64,
    p99_ns: f64,
    mean_ns: f64,
    ops_per_sec: f64,
};

fn computeStats(name: []const u8, batch: usize, sample_ns: []u64) BenchStats {
    std.mem.sort(u64, sample_ns, {}, comptime std.sort.asc(u64));
    const n = sample_ns.len;
    var sum: u128 = 0;
    for (sample_ns) |s| sum += s;

    const batch_f: f64 = @floatFromInt(batch);
    const mean_ns = (@as(f64, @floatFromInt(sum)) / @as(f64, @floatFromInt(n))) / batch_f;
    const p50_ns = @as(f64, @floatFromInt(sample_ns[(n * 50) / 100])) / batch_f;
    const p95_ns = @as(f64, @floatFromInt(sample_ns[@min(n - 1, (n * 95) / 100)])) / batch_f;
    const p99_ns = @as(f64, @floatFromInt(sample_ns[@min(n - 1, (n * 99) / 100)])) / batch_f;
    const ops_per_sec = if (mean_ns > 0.0) 1_000_000_000.0 / mean_ns else 0.0;

    return .{
        .name = name,
        .p50_ns = p50_ns,
        .p95_ns = p95_ns,
        .p99_ns = p99_ns,
        .mean_ns = mean_ns,
        .ops_per_sec = ops_per_sec,
    };
}

fn printStats(s: BenchStats) void {
    std.debug.print(
        "{s:<30} p50={d:>10.1} ns  p95={d:>10.1} ns  p99={d:>10.1} ns  mean={d:>10.1} ns  {d:>10.0} ops/s\n",
        .{ s.name, s.p50_ns, s.p95_ns, s.p99_ns, s.mean_ns, s.ops_per_sec },
    );
}

fn runBench(
    allocator: std.mem.Allocator,
    name: []const u8,
    warmup: usize,
    samples: usize,
    batch: usize,
    ctx: anytype,
    comptime op: fn (@TypeOf(ctx)) anyerror!void,
) !BenchStats {
    for (0..warmup) |_| try op(ctx);

    const timings = try allocator.alloc(u64, samples);
    defer allocator.free(timings);

    for (timings) |*slot| {
        const t0 = nowNs();
        for (0..batch) |_| try op(ctx);
        slot.* = nowNs() - t0;
    }

    return computeStats(name, batch, timings);
}

pub fn main() !void {
    try wally.init(0);
    defer wally.cleanup(0) catch {};

    const allocator = std.heap.c_allocator;
    const is_debug = builtin.mode == .debug;
    const fast_warmup: usize = if (is_debug) 32 else 256;
    const fast_samples: usize = if (is_debug) 40 else 160;
    const fast_batch: usize = if (is_debug) 16 else 128;

    const ec_warmup: usize = if (is_debug) 8 else 32;
    const ec_samples: usize = if (is_debug) 20 else 80;
    const ec_batch: usize = if (is_debug) 4 else 16;

    std.debug.print(
        "=== evmts/libwally-core Zig Benchmarks (mode={s}) ===\n",
        .{@tagName(builtin.mode)},
    );

    // Deterministic fixtures
    const raw32 = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const hex64 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    var seed64: [64]u8 = undefined;
    for (&seed64, 0..) |*b, i| b.* = @intCast(i);

    var master_key: wally.c.ext_key = undefined;
    try wally.bip32KeyFromSeed(&seed64, wally.BIP32_VER_MAIN_PRIVATE, wally.BIP32_FLAG_KEY_PRIVATE, &master_key);

    const bip44_path = [_]u32{ 0x8000002C, 0x80000000, 0x80000000, 0, 0 };
    var child_key: wally.c.ext_key = undefined;
    try wally.bip32KeyFromParentPath(&master_key, &bip44_path, wally.BIP32_FLAG_KEY_PRIVATE, &child_key);

    var witprog: [wally.WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN]u8 = undefined;
    const witprog_len = try wally.witnessProgram(&child_key.pub_key, wally.WALLY_SCRIPT_HASH160, &witprog);

    var segwit_addr_ptr: [*c]u8 = null;
    try wally.addrSegwitFromBytes(witprog[0..witprog_len], "bc", 0, &segwit_addr_ptr);
    defer wally.freeString(segwit_addr_ptr);

    const privkey = [_]u8{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    };
    var pubkey: [wally.EC_PUBLIC_KEY_LEN]u8 = undefined;
    try wally.ecPublicKeyFromPrivateKey(&privkey, &pubkey);
    const xonly_pubkey = pubkey[1..];

    var msg_hash: [wally.EC_MESSAGE_HASH_LEN]u8 = undefined;
    try wally.sha256("evmts/libwally-core benchmark payload", &msg_hash);
    const aux_rand: [32]u8 = @splat(0x5a);

    var schnorr_sig: [wally.EC_SIGNATURE_LEN]u8 = undefined;
    try wally.schnorrSigFromBytes(&privkey, &msg_hash, &aux_rand, &schnorr_sig);
    try wally.schnorrSigVerify(xonly_pubkey, &msg_hash, &schnorr_sig);

    // 1. Hex encoding / decoding
    printStats(try runBench(allocator, "hex/bytesToHex-32B", fast_warmup, fast_samples, fast_batch, raw32, struct {
        fn op(data: [32]u8) !void {
            var out: [64]u8 = undefined;
            try wally.bytesToHex(&data, &out);
            std.mem.doNotOptimizeAway(&out);
        }
    }.op));

    printStats(try runBench(allocator, "hex/hexToBytes-32B", fast_warmup, fast_samples, fast_batch, hex64, struct {
        fn op(hex: *const [64]u8) !void {
            var out: [32]u8 = undefined;
            try wally.hexToBytes(hex, &out);
            std.mem.doNotOptimizeAway(&out);
        }
    }.op));

    // 2. SHA256 baseline
    printStats(try runBench(allocator, "crypto/sha256-64B", fast_warmup, fast_samples, fast_batch, seed64, struct {
        fn op(data: [64]u8) !void {
            var out: [wally.SHA256_LEN]u8 = undefined;
            try wally.sha256(&data, &out);
            std.mem.doNotOptimizeAway(&out);
        }
    }.op));

    // 3. BIP32 key derivation & Base58Check address
    printStats(try runBench(allocator, "bip32/keyFromSeed-64B", ec_warmup, ec_samples, ec_batch, seed64, struct {
        fn op(seed: [64]u8) !void {
            var key: wally.c.ext_key = undefined;
            try wally.bip32KeyFromSeed(&seed, wally.BIP32_VER_MAIN_PRIVATE, wally.BIP32_FLAG_KEY_PRIVATE, &key);
            std.mem.doNotOptimizeAway(&key);
        }
    }.op));

    const PathCtx = struct {
        master: *const wally.c.ext_key,
        path: []const u32,
    };
    printStats(try runBench(allocator, "bip32/derivePath-m44h0h0h00", ec_warmup, ec_samples, ec_batch, PathCtx{
        .master = &master_key,
        .path = &bip44_path,
    }, struct {
        fn op(ctx: PathCtx) !void {
            var derived: wally.c.ext_key = undefined;
            try wally.bip32KeyFromParentPath(ctx.master, ctx.path, wally.BIP32_FLAG_KEY_PRIVATE, &derived);
            std.mem.doNotOptimizeAway(&derived);
        }
    }.op));

    printStats(try runBench(allocator, "bip32/keyToAddress-P2PKH", fast_warmup, fast_samples, fast_batch, &child_key, struct {
        fn op(key: *const wally.c.ext_key) !void {
            var addr_ptr: [*c]u8 = null;
            try wally.bip32KeyToAddress(key, wally.WALLY_ADDRESS_TYPE_P2PKH, wally.WALLY_ADDRESS_VERSION_P2PKH_MAINNET, &addr_ptr);
            std.mem.doNotOptimizeAway(addr_ptr);
            wally.freeString(addr_ptr);
        }
    }.op));

    // 4. SegWit / bech32 encoding & decoding
    printStats(try runBench(allocator, "segwit/bech32-encode-P2WPKH", fast_warmup, fast_samples, fast_batch, witprog[0..witprog_len], struct {
        fn op(prog: []const u8) !void {
            var addr_ptr: [*c]u8 = null;
            try wally.addrSegwitFromBytes(prog, "bc", 0, &addr_ptr);
            std.mem.doNotOptimizeAway(addr_ptr);
            wally.freeString(addr_ptr);
        }
    }.op));

    printStats(try runBench(allocator, "segwit/bech32-decode-P2WPKH", fast_warmup, fast_samples, fast_batch, segwit_addr_ptr, struct {
        fn op(addr: [*c]u8) !void {
            var out: [wally.WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN]u8 = undefined;
            const n = try wally.addrSegwitToBytes(addr, "bc", 0, &out);
            std.mem.doNotOptimizeAway(n);
        }
    }.op));

    // 5. BIP340 Schnorr sign & verify
    const SignCtx = struct {
        priv: []const u8,
        hash: []const u8,
        aux: []const u8,
    };
    printStats(try runBench(allocator, "bip340/schnorr-sign", ec_warmup, ec_samples, ec_batch, SignCtx{
        .priv = &privkey,
        .hash = &msg_hash,
        .aux = &aux_rand,
    }, struct {
        fn op(ctx: SignCtx) !void {
            var sig: [wally.EC_SIGNATURE_LEN]u8 = undefined;
            try wally.schnorrSigFromBytes(ctx.priv, ctx.hash, ctx.aux, &sig);
            std.mem.doNotOptimizeAway(&sig);
        }
    }.op));

    const VerifyCtx = struct {
        xonly: []const u8,
        hash: []const u8,
        sig: []const u8,
    };
    printStats(try runBench(allocator, "bip340/schnorr-verify", ec_warmup, ec_samples, ec_batch, VerifyCtx{
        .xonly = xonly_pubkey,
        .hash = &msg_hash,
        .sig = &schnorr_sig,
    }, struct {
        fn op(ctx: VerifyCtx) !void {
            try wally.schnorrSigVerify(ctx.xonly, ctx.hash, ctx.sig);
        }
    }.op));
}
