const std = @import("std");
const wally = @import("libwally_core");

fn fuzzHexInput(raw: []const u8) !void {
    // 1. Arbitrary bytes -> bytesToHex -> hexToBytes exact roundtrip
    if (raw.len > 0 and raw.len <= 128) {
        var hex_buf: [256]u8 = undefined;
        const hex_slice = hex_buf[0 .. raw.len * 2];
        try wally.bytesToHex(raw, hex_slice);

        // Verify output is lowercase hex characters only
        for (hex_slice) |ch| {
            try std.testing.expect((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'));
        }

        var decoded_buf: [128]u8 = undefined;
        try wally.hexToBytes(hex_slice, decoded_buf[0..raw.len]);
        try std.testing.expectEqualSlices(u8, raw, decoded_buf[0..raw.len]);
    }

    // 2. Arbitrary bytes fed directly into hexToBytes must never crash or panic
    var out_buf: [128]u8 = undefined;
    const out_len = @min(out_buf.len, raw.len / 2);
    if (raw.len > 0 and out_len > 0) {
        _ = wally.hexToBytes(raw, out_buf[0..out_len]) catch {};
    }
}

fn fuzzBase58Input(raw: []const u8) !void {
    // 1. Valid payload -> Base58 & Base58Check exact roundtrip
    if (raw.len > 0 and raw.len <= 96) {
        inline for ([_]u32{ 0, wally.BASE58_FLAG_CHECKSUM }) |flags| {
            var encoded_ptr: [*c]u8 = null;
            try wally.base58FromBytes(raw, flags, &encoded_ptr);
            defer wally.freeString(encoded_ptr);

            var decoded: [128]u8 = undefined;
            const written = try wally.base58ToBytes(encoded_ptr, flags, &decoded);
            try std.testing.expectEqualSlices(u8, raw, decoded[0..written]);

            // Single-character mutation on checksummed Base58 must fail decoding
            if (flags == wally.BASE58_FLAG_CHECKSUM) {
                const enc = std.mem.span(@as([*:0]const u8, @ptrCast(encoded_ptr)));
                if (enc.len > 0 and enc.len < 192) {
                    var corrupted: [193]u8 = undefined;
                    @memcpy(corrupted[0..enc.len], enc);
                    corrupted[enc.len] = 0;
                    const idx = raw[0] % enc.len;
                    corrupted[idx] = if (corrupted[idx] == '1') '2' else '1';
                    const res = wally.base58ToBytes(@ptrCast(&corrupted), wally.BASE58_FLAG_CHECKSUM, &decoded);
                    try std.testing.expect(std.meta.isError(res));
                }
            }
        }
    }

    // 2. Arbitrary NUL-terminated bytes fed to base58ToBytes must never crash
    var nul_buf: [129]u8 = undefined;
    const copy_len = @min(raw.len, 128);
    @memcpy(nul_buf[0..copy_len], raw[0..copy_len]);
    for (nul_buf[0..copy_len]) |*b| {
        if (b.* == 0) b.* = 'X';
    }
    nul_buf[copy_len] = 0;

    var decode_buf: [160]u8 = undefined;
    _ = wally.base58ToBytes(@ptrCast(&nul_buf), 0, &decode_buf) catch {};
    _ = wally.base58ToBytes(@ptrCast(&nul_buf), wally.BASE58_FLAG_CHECKSUM, &decode_buf) catch {};
}

fn fuzzSegwitInput(raw: []const u8) !void {
    // 1. Valid witness programs: v0 P2WPKH (20B), v0 P2WSH (32B), v1 P2TR (32B)
    if (raw.len >= 20) {
        var prog20: [22]u8 = undefined;
        prog20[0] = 0x00; // OP_0
        prog20[1] = 20;
        @memcpy(prog20[2..22], raw[0..20]);

        var addr_ptr: [*c]u8 = null;
        try wally.addrSegwitFromBytes(&prog20, "bc", 0, &addr_ptr);
        defer wally.freeString(addr_ptr);

        var decoded: [wally.WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN]u8 = undefined;
        const decoded_len = try wally.addrSegwitToBytes(addr_ptr, "bc", 0, &decoded);
        try std.testing.expectEqualSlices(u8, &prog20, decoded[0..decoded_len]);

        // Wrong HRP must be rejected
        try std.testing.expect(std.meta.isError(wally.addrSegwitToBytes(addr_ptr, "tb", 0, &decoded)));

        // Single-char checksum corruption must be rejected
        const addr_slice = std.mem.span(@as([*:0]const u8, @ptrCast(addr_ptr)));
        if (addr_slice.len > 4 and addr_slice.len < 120) {
            var bad: [121]u8 = undefined;
            @memcpy(bad[0..addr_slice.len], addr_slice);
            bad[addr_slice.len] = 0;
            const pos = 4 + (raw[0] % (addr_slice.len - 4));
            bad[pos] = if (bad[pos] == 'q') 'p' else 'q';
            try std.testing.expect(std.meta.isError(wally.addrSegwitToBytes(@ptrCast(&bad), "bc", 0, &decoded)));
        }
    }

    if (raw.len >= 32) {
        // v1 Taproot (bech32m): OP_1 (0x51), push 32 (0x20), 32-byte x-only key
        var prog_tr: [34]u8 = undefined;
        prog_tr[0] = 0x51;
        prog_tr[1] = 32;
        @memcpy(prog_tr[2..34], raw[0..32]);

        var addr_ptr: [*c]u8 = null;
        try wally.addrSegwitFromBytes(&prog_tr, "bc", 0, &addr_ptr);
        defer wally.freeString(addr_ptr);

        const addr_slice = std.mem.span(@as([*:0]const u8, @ptrCast(addr_ptr)));
        try std.testing.expect(std.mem.startsWith(u8, addr_slice, "bc1p"));

        var decoded: [wally.WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN]u8 = undefined;
        const decoded_len = try wally.addrSegwitToBytes(addr_ptr, "bc", 0, &decoded);
        try std.testing.expectEqualSlices(u8, &prog_tr, decoded[0..decoded_len]);
    }

    // 2. Arbitrary malformed string fed to addrSegwitToBytes & addressToScriptPubKey
    var nul_buf: [129]u8 = undefined;
    const copy_len = @min(raw.len, 128);
    @memcpy(nul_buf[0..copy_len], raw[0..copy_len]);
    for (nul_buf[0..copy_len]) |*b| {
        if (b.* == 0) b.* = 'z';
    }
    nul_buf[copy_len] = 0;

    var out: [wally.WALLY_SEGWIT_ADDRESS_PUBKEY_MAX_LEN]u8 = undefined;
    _ = wally.addrSegwitToBytes(@ptrCast(&nul_buf), "bc", 0, &out) catch {};
    _ = wally.addrSegwitToBytes(@ptrCast(&nul_buf), "tb", 0, &out) catch {};
    _ = wally.addressToScriptPubKey(@ptrCast(&nul_buf), wally.WALLY_NETWORK_BITCOIN_MAINNET, &out) catch {};
}

fn fuzzBip32AndPsbtInput(raw: []const u8) !void {
    // 1. Arbitrary bytes to BIP32 seed: valid lengths (16, 32, 64) derive valid keys & addresses;
    //    invalid lengths return an error cleanly.
    var key: wally.c.ext_key = undefined;
    if (raw.len == 16 or raw.len == 32 or raw.len == 64) {
        if (wally.bip32KeyFromSeed(raw, wally.BIP32_VER_MAIN_PRIVATE, wally.BIP32_FLAG_KEY_PRIVATE, &key)) {
            var child: wally.c.ext_key = undefined;
            const child_idx: u32 = 0x80000000 | (@as(u32, raw[0]) & 0x7f);
            try wally.bip32KeyFromParent(&key, child_idx, wally.BIP32_FLAG_KEY_PRIVATE, &child);

            var addr_ptr: [*c]u8 = null;
            try wally.bip32KeyToAddress(&child, wally.WALLY_ADDRESS_TYPE_P2PKH, wally.WALLY_ADDRESS_VERSION_P2PKH_MAINNET, &addr_ptr);
            defer wally.freeString(addr_ptr);

            var spk_from_addr: [32]u8 = undefined;
            const spk_len = try wally.addressToScriptPubKey(addr_ptr, wally.WALLY_NETWORK_BITCOIN_MAINNET, &spk_from_addr);

            var spk_direct: [32]u8 = undefined;
            const direct_len = try wally.scriptPubKeyFromBytes(&child.pub_key, wally.WALLY_SCRIPT_HASH160, &spk_direct);
            try std.testing.expectEqualSlices(u8, spk_from_addr[0..spk_len], spk_direct[0..direct_len]);
        } else |_| {}
    } else if (raw.len > 0) {
        try std.testing.expectError(
            wally.WallyError.InvalidArgument,
            wally.bip32KeyFromSeed(raw, wally.BIP32_VER_MAIN_PRIVATE, wally.BIP32_FLAG_KEY_PRIVATE, &key),
        );
    }

    // 2. Arbitrary bytes to PSBT parser must never crash or leak
    if (raw.len > 0) {
        if (wally.psbtFromBytes(raw, 0)) |psbt| {
            wally.psbtFree(psbt);
        } else |_| {}
    }
}

fn fuzzSchnorrInput(raw: []const u8) !void {
    if (raw.len >= 96) {
        const priv = raw[0..32];
        const msg = raw[32..64];
        const aux = raw[64..96];

        if (wally.ecPrivateKeyVerify(priv)) {
            var pubkey: [wally.EC_PUBLIC_KEY_LEN]u8 = undefined;
            try wally.ecPublicKeyFromPrivateKey(priv, &pubkey);
            const xonly = pubkey[1..];

            var sig: [wally.EC_SIGNATURE_LEN]u8 = undefined;
            try wally.schnorrSigFromBytes(priv, msg, aux, &sig);

            // Valid signature must verify
            try wally.schnorrSigVerify(xonly, msg, &sig);

            // Mutating any byte in signature must fail verification
            var bad_sig = sig;
            bad_sig[raw[0] % bad_sig.len] ^= 0x01;
            try std.testing.expect(std.meta.isError(wally.schnorrSigVerify(xonly, msg, &bad_sig)));

            // Mutating any byte in message hash must fail verification
            var bad_msg: [32]u8 = undefined;
            @memcpy(&bad_msg, msg);
            bad_msg[raw[1] % bad_msg.len] ^= 0x80;
            try std.testing.expect(std.meta.isError(wally.schnorrSigVerify(xonly, &bad_msg, &sig)));
        } else |_| {}
    }

    // Arbitrary 32B pubkey + 32B msg + 64B sig verification must never crash
    if (raw.len >= 128) {
        _ = wally.schnorrSigVerify(raw[0..32], raw[32..64], raw[64..128]) catch {};
    }
}

test "native std.testing.fuzz target for hex, base58, segwit, BIP32, BIP340, and PSBT" {
    try wally.init(0);
    defer wally.cleanup(0) catch {};

    const corpus = [_][]const u8{
        "",
        "0",
        "deadbeef",
        "zzzz",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "psbt\xff\x00",
        "0123456789abcdef",
        "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10" ++
            "\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20" ++
            "\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\x30" ++
            "\x31\x32\x33\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x3e\x3f\x40" ++
            "\x41\x42\x43\x44\x45\x46\x47\x48\x49\x4a\x4b\x4c\x4d\x4e\x4f\x50" ++
            "\x51\x52\x53\x54\x55\x56\x57\x58\x59\x5a\x5b\x5c\x5d\x5e\x5f\x60" ++
            "\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f\x70" ++
            "\x71\x72\x73\x74\x75\x76\x77\x78\x79\x7a\x7b\x7c\x7d\x7e\x7f\x80",
    };

    const Harness = struct {
        fn testOne(_: void, smith: *std.testing.Smith) anyerror!void {
            var buf: [160]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 0x57414c59);
            const raw = buf[0..len];
            try fuzzHexInput(raw);
            try fuzzBase58Input(raw);
            try fuzzSegwitInput(raw);
            try fuzzBip32AndPsbtInput(raw);
            try fuzzSchnorrInput(raw);
        }
    };

    try std.testing.fuzz({}, Harness.testOne, .{ .corpus = &corpus });
}

test "deterministic PRNG fuzzing across hex, base58, bech32/bech32m, BIP32, BIP340, and PSBT" {
    try wally.init(0);
    defer wally.cleanup(0) catch {};

    var prng = std.Random.DefaultPrng.init(0x77616c6c7966757a);
    const random = prng.random();

    // 1. Hex & Base58 & SegWit & PSBT arbitrary byte fuzzing (512 cases)
    var buf: [160]u8 = undefined;
    for (0..512) |_| {
        const len = random.intRangeAtMost(usize, 0, buf.len);
        const slice = buf[0..len];
        random.bytes(slice);
        try fuzzHexInput(slice);
        try fuzzBase58Input(slice);
        try fuzzSegwitInput(slice);
        try fuzzBip32AndPsbtInput(slice);
    }

    // 2. Explicit valid BIP32 seed lengths (16, 32, 64 bytes) -> address & scriptPubKey consistency
    const seed_lens = [_]usize{ 16, 32, 64 };
    for (seed_lens) |slen| {
        for (0..48) |_| {
            random.bytes(buf[0..slen]);
            try fuzzBip32AndPsbtInput(buf[0..slen]);
        }
    }

    // 3. Explicit BIP340 Schnorr sign/verify + single-bit corruption rejection (64 keys)
    for (0..64) |_| {
        random.bytes(buf[0..128]);
        try fuzzSchnorrInput(buf[0..128]);
    }
}
