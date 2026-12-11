//! Mints bounded principal capabilities and spends exact-intent confirmations.
const std = @import("std");
const crypto = @import("../crypto.zig");
const identity = @import("principal.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;
const Error = identity.Error;
const TokenKey = [16]u8;
const PrincipalKey = [32]u8;

pub const receipt_lifetime_ms = 60_000;
pub const Principal = struct {
    issuer: *const anyopaque,
    id: PrincipalKey,
    serial: u64,

    pub fn format(_: Principal, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[PRINCIPAL]");
    }

    pub fn jsonStringify(_: Principal, stream: anytype) !void {
        try stream.write("[PRINCIPAL]");
    }
};

pub const Confirmed = struct { operation: Text, target: [32]u8 };

pub const Token = struct {
    value: [32]u8,

    pub fn format(_: Token, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[REDACTED]");
    }

    pub fn jsonStringify(_: Token, stream: anytype) !void {
        try stream.write("[REDACTED]");
    }

    pub fn wipe(token: *Token) void {
        std.crypto.secureZero(u8, &token.value);
    }
};

pub const Sources = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!u64,
    random: *const fn (?*anyopaque, std.Io, []u8) (std.Io.Cancelable || error{EntropyUnavailable})!void,
};

pub const Limits = struct { principals: usize = 16_384, receipts: usize = 4096 };

const Minted = struct {
    arena: *std.heap.ArenaAllocator,
    facts: identity.Authority,
    serial: u64,
};

const Receipt = struct {
    arena: *std.heap.ArenaAllocator,
    hash: [32]u8,
    operation: Text,
    owner_session: Text,
    owner_subject: Text,
    target: [32]u8,
    expires: u64,
};

/// Pin the issuer at its address from the first mint until the last call ends.
pub const Issuer = struct {
    allocator: Allocator,
    io: std.Io,
    verify: identity.Verify,
    sources: Sources,
    digest: crypto.Digest,
    limits: Limits,
    mutex: std.Io.Mutex = .init,
    minted: std.AutoHashMapUnmanaged(PrincipalKey, Minted) = .empty,
    receipts: std.ArrayList(Receipt) = .empty,
    next_serial: u64 = 1,

    pub fn init(
        allocator: Allocator,
        io: std.Io,
        verified: identity.Verify,
        sources: Sources,
        digest: crypto.Digest,
        limits: Limits,
    ) Error!Issuer {
        if (limits.principals == 0 or limits.receipts == 0) return error.ResourceLimit;
        return .{
            .allocator = allocator,
            .io = io,
            .verify = verified,
            .sources = sources,
            .digest = digest,
            .limits = limits,
        };
    }

    pub fn deinit(issuer: *Issuer) void {
        var it = issuer.minted.valueIterator();
        while (it.next()) |entry| identity.release(entry.arena);
        issuer.minted.deinit(issuer.allocator);
        for (issuer.receipts.items) |entry| identity.release(entry.arena);
        issuer.receipts.deinit(issuer.allocator);
        issuer.* = undefined;
    }

    pub fn mint(issuer: *Issuer, evidence: identity.Evidence) Error!Principal {
        if (!identity.valid(evidence.credential())) return error.UnknownDoor;
        if (evidence == .frame and !identity.valid(evidence.frame.plugin)) return error.UnknownDoor;

        var scratch = std.heap.ArenaAllocator.init(issuer.allocator);
        defer scratch.deinit();
        const session = try issuer.verify.session(issuer.verify.context, scratch.allocator(), issuer.io, evidence);
        const arena = try identity.own(issuer.allocator);
        errdefer identity.release(arena);
        const facts = try identity.bind(arena.allocator(), evidence, session);

        var key: PrincipalKey = undefined;
        defer std.crypto.secureZero(u8, &key);
        try issuer.sources.random(issuer.sources.context, issuer.io, &key);
        try issuer.mutex.lock(issuer.io);
        defer issuer.mutex.unlock(issuer.io);
        if (issuer.minted.count() >= issuer.limits.principals) return error.ResourceLimit;
        if (issuer.minted.contains(key)) return error.EntropyUnavailable;
        const serial = issuer.next_serial;
        const following = std.math.add(u64, serial, 1) catch return error.ResourceLimit;
        try issuer.minted.put(issuer.allocator, key, .{ .arena = arena, .facts = facts, .serial = serial });
        issuer.next_serial = following;
        return .{ .issuer = issuer, .id = key, .serial = serial };
    }

    pub fn revoke(issuer: *Issuer, principal: Principal) void {
        issuer.mutex.lockUncancelable(issuer.io);
        defer issuer.mutex.unlock(issuer.io);
        _ = issuer.find(principal) orelse return;
        const entry = issuer.minted.fetchRemove(principal.id) orelse return;
        identity.release(entry.value.arena);
    }

    /// The returned facts are detached into the supplied result arena.
    pub fn authority(issuer: *Issuer, arena: Allocator, principal: Principal) Error!?identity.Authority {
        try issuer.mutex.lock(issuer.io);
        defer issuer.mutex.unlock(issuer.io);
        const person = issuer.find(principal) orelse return null;
        return try identity.clone(arena, person.facts);
    }

    fn find(issuer: *const Issuer, principal: Principal) ?Minted {
        if (principal.issuer != @as(*const anyopaque, @ptrCast(issuer))) return null;
        const minted = issuer.minted.get(principal.id) orelse return null;
        return if (minted.serial == principal.serial) minted else null;
    }

    pub fn receipt(issuer: *Issuer, principal: Principal, confirmed: Confirmed) Error!Token {
        // Authorize before drawing a token and recheck under the publication lock.
        {
            try issuer.mutex.lock(issuer.io);
            defer issuer.mutex.unlock(issuer.io);
            const actor = issuer.find(principal) orelse return error.NotAPerson;
            if (actor.facts.act != null) return error.NotAPerson;
        }
        var raw: TokenKey = undefined;
        defer std.crypto.secureZero(u8, &raw);
        try issuer.sources.random(issuer.sources.context, issuer.io, &raw);
        var token: Token = .{ .value = std.fmt.bytesToHex(raw, .lower) };
        errdefer token.wipe();
        const hash = issuer.digest.hash(&token.value) catch return error.EntropyUnavailable;

        try issuer.mutex.lock(issuer.io);
        defer issuer.mutex.unlock(issuer.io);
        const actor = issuer.find(principal) orelse return error.NotAPerson;
        if (actor.facts.act != null) return error.NotAPerson;
        const now = try issuer.sources.now_ms(issuer.sources.context, issuer.io);
        const expiry = std.math.add(u64, now, receipt_lifetime_ms) catch return error.ResourceLimit;
        var index: usize = 0;
        while (index < issuer.receipts.items.len) {
            const entry = issuer.receipts.items[index];
            if (now >= entry.expires) {
                identity.release(issuer.receipts.swapRemove(index).arena);
                continue;
            }
            if (std.crypto.timing_safe.eql([32]u8, hash, entry.hash)) return error.EntropyUnavailable;
            index += 1;
        }
        if (issuer.receipts.items.len >= issuer.limits.receipts) return error.ResourceLimit;
        const arena = try identity.own(issuer.allocator);
        errdefer identity.release(arena);
        const allocator = arena.allocator();
        try issuer.receipts.append(issuer.allocator, .{
            .arena = arena,
            .hash = hash,
            .operation = try allocator.dupe(u8, confirmed.operation),
            .owner_session = try allocator.dupe(u8, actor.facts.session),
            .owner_subject = try allocator.dupe(u8, actor.facts.subject),
            .target = confirmed.target,
            .expires = expiry,
        });
        return token;
    }

    /// Any mint of this issuer can consume a matching token. Only a person
    /// with the original verified session and intent can redeem it.
    pub fn redeem(issuer: *Issuer, token: Text, principal: Principal, confirmed: Confirmed) Error!void {
        try issuer.mutex.lock(issuer.io);
        defer issuer.mutex.unlock(issuer.io);
        const actor = issuer.find(principal) orelse return error.NotAPerson;
        const stored = try issuer.take(token);
        defer if (stored) |entry| identity.release(entry.arena);
        if (actor.facts.act != null) return error.NotAPerson;
        const entry = stored orelse return error.ReceiptInvalid;
        if (!identity.equal(entry.owner_session, actor.facts.session) or
            !identity.equal(entry.owner_subject, actor.facts.subject) or
            !identity.equal(entry.operation, confirmed.operation) or
            !std.crypto.timing_safe.eql([32]u8, entry.target, confirmed.target)) return error.ReceiptInvalid;
        const protection = issuer.io.swapCancelProtection(.blocked);
        defer _ = issuer.io.swapCancelProtection(protection);
        const now = try issuer.sources.now_ms(issuer.sources.context, issuer.io);
        if (now >= entry.expires) return error.ReceiptExpired;
    }

    fn take(issuer: *Issuer, token: Text) Error!?Receipt {
        if (token.len != 32) return null;
        for (token) |byte| switch (byte) {
            '0'...'9', 'a'...'f' => {},
            else => return null,
        };
        const hash = issuer.digest.hash(token) catch return error.EntropyUnavailable;
        for (issuer.receipts.items, 0..) |entry, index| {
            if (std.crypto.timing_safe.eql([32]u8, hash, entry.hash)) return issuer.receipts.swapRemove(index);
        }
        return null;
    }
};
