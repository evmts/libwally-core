//! Runs the `zig.md` examples and checks their documented results.
//!
//! Each example below is a copy of a `zig.md` code block. The last test fails
//! when a block in the "Basic Examples" section is missing here, so an edited
//! example must be copied here and must still pass.

const testing = @import("std").testing;

const guide = @embedFile("zig.md");
const this_file = @embedFile("docs_test.zig");

const mnemonic_example = struct {
    const std = @import("std");
    const wally = @import("libwally_core");

    pub fn main() !void {
        // Initialize library
        try wally.init(0);
        defer wally.cleanup(0) catch {};

        // 128-bit entropy for a 12-word mnemonic (use a CSPRNG in production)
        const entropy = [_]u8{
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        };

        // Generate mnemonic from entropy
        var mnemonic_ptr: [*c]u8 = null;
        try wally.bip39MnemonicFromBytes(&entropy, &mnemonic_ptr);
        defer wally.freeString(mnemonic_ptr);

        const mnemonic = std.mem.span(@as([*:0]const u8, @ptrCast(mnemonic_ptr)));
        std.debug.print("Mnemonic: {s}\n", .{mnemonic});

        // Convert mnemonic to seed
        var seed: [wally.BIP39_SEED_LEN_512]u8 = undefined;
        try wally.bip39MnemonicToSeed(
            mnemonic_ptr,
            null, // no passphrase
            &seed,
        );

        // Create master key from seed
        const master_key = try wally.bip32KeyFromSeedAlloc(
            &seed,
            wally.BIP32_VER_MAIN_PRIVATE,
            wally.BIP32_FLAG_KEY_PRIVATE,
        );
        defer wally.bip32KeyFree(master_key);

        std.debug.print("Master key created successfully!\n", .{});
    }
};

const snippets = struct {
    const std = @import("std");
    const wally = @import("libwally_core");

    // The values come from an independent BIP39/BIP32 implementation, not from wally.
    const documented_mnemonic = "abandon amount liar amount expire adjust cage candy arch gather drum buyer";
    const documented_seed = "3779b041fab425e9c0fd55846b2a03e9a388fb12784067bd8ebdb464c2574a05" ++
        "bcc7a8eb54d7b2a2c8420ff60f630722ea5132d28605dbc996c8ca7d7a8311c0";
    const documented_address = "128BCBZndgrPXzEgF4QbVR3jnQGwzRtEz5";
    const documented_sha256 = "8a208c3f523f64f8a52434688d9ca442483cd3007a108fd79325a0fab9b71376";
    const documented_public_key = "0284bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0";

    fn expectHex(expected: []const u8, bytes: []const u8) !void {
        var buffer: [256]u8 = undefined;
        try wally.bytesToHex(bytes, &buffer);
        try testing.expectEqualStrings(expected, buffer[0 .. bytes.len * 2]);
    }

    fn keys() !void {
        try wally.init(0);
        defer wally.cleanup(0) catch {};

        const entropy = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
        var mnemonic_ptr: [*c]u8 = null;
        try wally.bip39MnemonicFromBytes(&entropy, &mnemonic_ptr);
        defer wally.freeString(mnemonic_ptr);
        try testing.expectEqualStrings(documented_mnemonic, std.mem.span(@as([*:0]const u8, @ptrCast(mnemonic_ptr))));
        var seed: [wally.BIP39_SEED_LEN_512]u8 = undefined;
        try wally.bip39MnemonicToSeed(mnemonic_ptr, null, &seed);
        try expectHex(documented_seed, &seed);
        const master_key = try wally.bip32KeyFromSeedAlloc(&seed, wally.BIP32_VER_MAIN_PRIVATE, wally.BIP32_FLAG_KEY_PRIVATE);
        defer wally.bip32KeyFree(master_key);

        // Derive m/44'/0'/0'/0/0 (first receive address)
        const path = [_]u32{
            0x8000002C, // 44' (purpose)
            0x80000000, // 0'  (coin type - Bitcoin)
            0x80000000, // 0'  (account)
            0, // 0   (external chain)
            0, // 0   (address index)
        };

        var child_key: wally.c.ext_key = undefined;
        try wally.bip32KeyFromParentPath(
            master_key,
            &path,
            wally.BIP32_FLAG_KEY_PRIVATE,
            &child_key,
        );

        // Generate P2PKH address from child key
        var address_ptr: [*c]u8 = null;
        try wally.bip32KeyToAddress(
            &child_key,
            wally.WALLY_ADDRESS_TYPE_P2PKH,
            wally.WALLY_ADDRESS_VERSION_P2PKH_MAINNET,
            &address_ptr,
        );
        defer wally.freeString(address_ptr);

        const address = std.mem.span(@as([*:0]const u8, @ptrCast(address_ptr)));
        std.debug.print("Address: {s}\n", .{address});

        try testing.expectEqualStrings(documented_address, address);
    }

    fn hashing() !void {
        const data = "Hello, Bitcoin!";
        var hash: [wally.SHA256_LEN]u8 = undefined;
        try wally.sha256(data, &hash);

        // Convert to hex
        var hex: [wally.SHA256_LEN * 2]u8 = undefined;
        try wally.bytesToHex(&hash, &hex);

        std.debug.print("SHA256: {s}\n", .{hex});

        try testing.expectEqualStrings(documented_sha256, &hex);
    }

    fn signing() !void {
        // Private key (use a CSPRNG in production)
        const privkey = [_]u8{
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
        };

        // Verify it's valid
        try wally.ecPrivateKeyVerify(&privkey);

        // Get public key
        var pubkey: [wally.EC_PUBLIC_KEY_LEN]u8 = undefined;
        try wally.ecPublicKeyFromPrivateKey(&privkey, &pubkey);

        // Sign a message hash
        var message_hash: [wally.EC_MESSAGE_HASH_LEN]u8 = undefined;
        try wally.sha256("Sign this message", &message_hash);

        var signature: [wally.EC_SIGNATURE_LEN]u8 = undefined;
        try wally.ecSigFromBytes(
            &privkey,
            &message_hash,
            wally.EC_FLAG_ECDSA,
            &signature,
        );

        // Verify signature
        try wally.ecSigVerify(
            &pubkey,
            &message_hash,
            wally.EC_FLAG_ECDSA,
            &signature,
        );

        std.debug.print("Signature verified successfully!\n", .{});

        try expectHex(documented_public_key, &pubkey);
        message_hash[0] ^= 1;
        try testing.expectError(
            wally.WallyError.InvalidArgument,
            wally.ecSigVerify(&pubkey, &message_hash, wally.EC_FLAG_ECDSA, &signature),
        );
        const zero_key: [wally.EC_PRIVATE_KEY_LEN]u8 = @splat(0);
        try testing.expectError(wally.WallyError.InvalidArgument, wally.ecPrivateKeyVerify(&zero_key));
    }

    fn transaction() !void {
        // Create a new transaction
        const tx = try wally.txInit(
            2, // version
            0, // locktime
            1, // num inputs
            1, // num outputs
        );
        defer wally.txFree(tx);

        // Note: Adding inputs and outputs requires constructing
        // wally_tx_input and wally_tx_output structs using the C API
        // See the wally.c namespace for full transaction construction

        // Get transaction ID
        var txid: [wally.WALLY_TXHASH_LEN]u8 = undefined;
        try wally.txGetTxid(tx, &txid);

        try testing.expectEqual(@as(u32, 2), tx.version);
        try testing.expectEqual(@as(usize, 0), tx.num_inputs);
        try testing.expectEqual(@as(usize, 0), tx.num_outputs);
    }

    fn initialization() !void {
        try wally.init(0);
        defer wally.cleanup(0) catch {};
    }
};

test "zig.md: generate a BIP39 mnemonic and derive keys" {
    try mnemonic_example.main();
}

test "zig.md: derive child keys using BIP32 paths" {
    try snippets.keys();
}

test "zig.md: hash data with SHA256" {
    try snippets.hashing();
}

test "zig.md: create and sign with ECDSA" {
    try snippets.initialization();
    try snippets.signing();
}

test "zig.md: create a Bitcoin transaction" {
    try snippets.transaction();
}

test "zig.md: C return codes map to WallyError" {
    const wally = snippets.wally;
    try wally.checkError(wally.WALLY_OK);
    try testing.expectError(error.Error, wally.checkError(-1));
    try testing.expectError(error.InvalidArgument, wally.checkError(-2));
    try testing.expectError(error.OutOfMemory, wally.checkError(-3));
}

test "zig.md: the c namespace includes Elements/Liquid by default" {
    const wally = snippets.wally;
    var enabled: usize = 0;
    try wally.checkError(wally.c.wally_is_elements_build(&enabled));
    try testing.expectEqual(@as(usize, 1), enabled);
}

test "zig.md: bzero clears a key buffer" {
    var privkey: [32]u8 = @splat(0xaa);
    snippets.wally.bzero(&privkey, privkey.len);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &privkey);
}

test "zig.md: every Basic Examples block runs in this file" {
    const std = snippets.std;
    const gpa = testing.allocator;
    const source = try squeeze(gpa, this_file);
    defer gpa.free(source);

    const start = std.mem.find(u8, guide, "### Initialize the library").?;
    const end = std.mem.find(u8, guide, "### Advanced Usage").?;
    var rest = guide[start..end];
    var blocks: usize = 0;
    while (std.mem.find(u8, rest, "```zig\n")) |open| {
        const body = rest[open + "```zig\n".len ..];
        const close = std.mem.find(u8, body, "\n```").?;
        const block = try squeeze(gpa, body[0 .. close + 1]);
        defer gpa.free(block);
        if (std.mem.find(u8, source, block) == null) {
            std.debug.print("zig.md example is not in src/docs_test.zig:\n{s}\n", .{body[0..close]});
            return error.ExampleNotTested;
        }
        blocks += 1;
        rest = body[close + 1 ..];
    }
    try testing.expectEqual(@as(usize, 6), blocks);
}

/// Drops blank lines and indentation, and collapses runs of spaces, so an
/// example matches at any nesting depth.
fn squeeze(gpa: snippets.std.mem.Allocator, text: []const u8) ![]u8 {
    const std = snippets.std;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        var first = true;
        while (words.next()) |word| {
            if (!first) try out.append(gpa, ' ');
            try out.appendSlice(gpa, word);
            first = false;
        }
        if (!first) try out.append(gpa, '\n');
    }
    return out.toOwnedSlice(gpa);
}
