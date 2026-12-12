//! Pinned replay-key lookup against attempts owned by the dispatching run.
const std = @import("std");
const action = @import("../action_key.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const db = @import("../database.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = action.Error || db.DatabaseError || error{ InvalidAttempt, DecodeFailed };
pub const Scope = enum { run, composition };

pub const Derivation = struct {
    context: ?*anyopaque,
    candidates: *const fn (?*anyopaque, Allocator, Io, []const u8, Scope) Error!action.CandidateKeys,
};

pub const Authored = struct {
    action: action.ActionIdentity,
    digest: crypto.Digest,
    ordinal_scope: []const u8,
    ordinal: u64,
    cache: ?action.CacheContext = null,

    pub fn derivation(authored: *Authored) Derivation {
        return .{ .context = authored, .candidates = derive };
    }

    fn derive(context: ?*anyopaque, allocator: Allocator, io: Io, execution: []const u8, scope: Scope) Error!action.CandidateKeys {
        const authored: *const Authored = @ptrCast(@alignCast(context orelse return error.InvalidActionKey));
        try io.checkCancel();
        const cache = if (scope == .composition) authored.cache else null;
        return authored.action.compositionCandidates(allocator, authored.digest, execution, authored.ordinal_scope, authored.ordinal, cache);
    }
};

pub const Probe = struct {
    context: ?*anyopaque,
    /// The read address always belongs to the dispatching child. An ancestor
    /// contributes key material when its attempt rows were copied there.
    held: *const fn (?*anyopaque, Io, []const u8, keys.StoredKey) Error!bool,
};

pub fn resolve(allocator: Allocator, io: Io, run: []const u8, origins: []const []const u8, derive: Derivation, probe: Probe) Error!keys.StoredKey {
    try io.checkCancel();
    if (origins.len == 0) {
        const candidates = try derive.candidates(derive.context, allocator, io, run, .composition);
        for (candidates.older()) |key| {
            try io.checkCancel();
            if (try probe.held(probe.context, io, run, key)) return key;
        }
        return candidates.current;
    }

    var seen: std.AutoHashMapUnmanaged([64]u8, void) = .empty;
    defer seen.deinit(allocator);
    var origin = run;
    var fallback: ?keys.StoredKey = null;
    for (0..origins.len + 1) |index| {
        for ([_]Scope{ .run, .composition }) |scope| {
            try io.checkCancel();
            const candidates = try derive.candidates(derive.context, allocator, io, origin, scope);
            if (fallback == null) fallback = candidates.current;
            if (try inspect(allocator, io, run, probe, &seen, candidates.current)) return candidates.current;
            for (candidates.older()) |key| {
                if (try inspect(allocator, io, run, probe, &seen, key)) return key;
            }
        }
        if (index < origins.len) origin = origins[index];
    }
    return fallback orelse error.InvalidActionKey;
}

fn inspect(allocator: Allocator, io: Io, run: []const u8, probe: Probe, seen: *std.AutoHashMapUnmanaged([64]u8, void), key: keys.StoredKey) Error!bool {
    try io.checkCancel();
    if ((try seen.getOrPut(allocator, key.hash)).found_existing) return false;
    return probe.held(probe.context, io, run, key);
}

test "replay selection prefers child run keys and only probes copied attempt addresses in the child" {
    const Fixture = struct {
        log: [12]u8 = undefined,
        length: usize = 0,
        match: u8 = 'a',

        fn candidates(_: ?*anyopaque, _: Allocator, _: Io, id: []const u8, scope: Scope) Error!action.CandidateKeys {
            const child = std.mem.eql(u8, id, "child");
            const forms: [3]u8 = if (child)
                (if (scope == .run) "123".* else "425".*)
            else
                (if (scope == .run) "678".* else "97a".*);
            return .{
                .current = .{ .hash = @splat(forms[0]) },
                .legacy = .{ .{ .hash = @splat(forms[1]) }, .{ .hash = @splat(forms[2]) }, undefined },
                .count = 2,
            };
        }

        fn held(context: ?*anyopaque, _: Io, run: []const u8, key: keys.StoredKey) Error!bool {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, run, "child") or fixture.length == fixture.log.len) return error.InvalidAttempt;
            fixture.log[fixture.length] = key.hash[0];
            fixture.length += 1;
            return key.hash[0] == fixture.match;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const derive: Derivation = .{ .context = null, .candidates = Fixture.candidates };
    const probe: Probe = .{ .context = &fixture, .held = Fixture.held };
    const inherited = try resolve(allocator, io, "child", &.{"parent"}, derive, probe);
    try std.testing.expectEqual('a', inherited.hash[0]);
    try std.testing.expectEqualStrings("123456789a", fixture.log[0..fixture.length]);
    fixture.length = 0;
    fixture.match = '5';
    const ordinary = try resolve(allocator, io, "child", &.{}, derive, probe);
    try std.testing.expectEqual('5', ordinary.hash[0]);
    try std.testing.expectEqualStrings("25", fixture.log[0..fixture.length]);
    fixture.length = 0;
    fixture.match = 'f';
    const new_run = try resolve(allocator, io, "child", &.{"parent"}, derive, probe);
    try std.testing.expectEqual('1', new_run.hash[0]);
}
