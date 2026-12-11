// SPDX-License-Identifier: Apache-2.0
//! Replay record for publishing both native Jujutsu workspace-add boundaries.
const std = @import("std");
const crypto = @import("../../crypto.zig");
const object = @import("object.zig");

const Id = object.Id;
const Digest = [32]u8;
const Allocator = std.mem.Allocator;
const magic = "SMTHRS-JJ-WORKSPACE-ADD\x00\x01";
const header_bytes = magic.len + 3 * @sizeOf(Id) + 2 * @sizeOf(Digest) + 8 + 5 * 4;
const max_registry = 8 * 1024 * 1024;
const max_path = 65_536;
const max_name = 4096;
pub const filename = "smithers-workspace-add-intent.v1";
pub const max_bytes = header_bytes + 2 * max_registry + 2 * max_path + max_name;
pub const max_actions = 200_000;
pub const Error = Allocator.Error || crypto.DigestError || error{ InvalidWorkspaceAddIntent, WorkspaceAddDiverged };

pub const Intent = struct {
    before: Id,
    registration: Id,
    initial: Id,
    source_checkout: Digest,
    /// A fingerprint of the granted destination descriptor's OS identity.
    destination_identity: Digest,
    actions: u32,
    cursor: u32 = 0,
    workspace: []const u8,
    destination: []const u8,
    repo_pointer: []const u8,
    registry_before: []const u8,
    registry_after: []const u8,

    pub fn encode(intent: Intent, allocator: Allocator) Error![]u8 {
        try intent.validate();
        const parts = intent.fields();
        var len: usize = header_bytes;
        for (parts) |bytes| len += bytes.len;
        const bytes = try allocator.alloc(u8, len);
        var at: usize = 0;
        put(bytes, &at, magic);
        put(bytes, &at, &intent.before);
        put(bytes, &at, &intent.registration);
        put(bytes, &at, &intent.initial);
        put(bytes, &at, &intent.source_checkout);
        put(bytes, &at, &intent.destination_identity);
        uint(bytes, &at, intent.actions);
        uint(bytes, &at, intent.cursor);
        for (parts) |part| uint(bytes, &at, @intCast(part.len));
        for (parts) |part| put(bytes, &at, part);
        return bytes;
    }

    /// The decoded record borrows its variable-length fields from the input.
    pub fn decode(bytes: []const u8) Error!Intent {
        if (bytes.len < header_bytes or bytes.len > max_bytes or !std.mem.startsWith(u8, bytes, magic))
            return error.InvalidWorkspaceAddIntent;
        var at: usize = magic.len;
        const before = take(bytes, &at, @sizeOf(Id)).*;
        const registration = take(bytes, &at, @sizeOf(Id)).*;
        const initial = take(bytes, &at, @sizeOf(Id)).*;
        const source_checkout = take(bytes, &at, @sizeOf(Digest)).*;
        const identity = take(bytes, &at, @sizeOf(Digest)).*;
        const actions = std.mem.readInt(u32, take(bytes, &at, 4), .little);
        const cursor = std.mem.readInt(u32, take(bytes, &at, 4), .little);
        var sizes: [5]u32 = undefined;
        for (&sizes) |*len| len.* = std.mem.readInt(u32, take(bytes, &at, 4), .little);
        var parts: [sizes.len][]const u8 = undefined;
        for (sizes, &parts) |len, *part| {
            if (len > bytes.len - at) return error.InvalidWorkspaceAddIntent;
            part.* = bytes[at..][0..len];
            at += len;
        }
        if (at != bytes.len) return error.InvalidWorkspaceAddIntent;
        const intent: Intent = .{
            .before = before,
            .registration = registration,
            .initial = initial,
            .source_checkout = source_checkout,
            .destination_identity = identity,
            .actions = actions,
            .cursor = cursor,
            .workspace = parts[0],
            .destination = parts[1],
            .repo_pointer = parts[2],
            .registry_before = parts[3],
            .registry_after = parts[4],
        };
        try intent.validate();
        return intent;
    }

    pub fn confirmed(intent: Intent, action: u32) Error!Intent {
        if (action != intent.cursor or action >= intent.actions) return error.InvalidWorkspaceAddIntent;
        var next = intent;
        next.cursor += 1;
        return next;
    }

    fn fields(intent: Intent) [5][]const u8 {
        return .{ intent.workspace, intent.destination, intent.repo_pointer, intent.registry_before, intent.registry_after };
    }

    fn validate(intent: Intent) Error!void {
        if (intent.cursor > intent.actions or intent.actions > max_actions or
            same(intent.before, intent.registration) or same(intent.before, intent.initial) or same(intent.registration, intent.initial) or
            same(intent.registration, object.root_commit) or same(intent.initial, object.root_commit))
            return error.InvalidWorkspaceAddIntent;
        if (intent.workspace.len == 0 or intent.workspace.len > max_name or !std.unicode.utf8ValidateSlice(intent.workspace) or
            intent.destination.len == 0 or intent.destination.len > max_path or intent.destination[0] != '/' or
            intent.repo_pointer.len == 0 or intent.repo_pointer.len > max_path or
            intent.registry_before.len > max_registry or intent.registry_after.len > max_registry or
            std.mem.eql(u8, intent.registry_before, intent.registry_after)) return error.InvalidWorkspaceAddIntent;
        for ([_][]const u8{ intent.workspace, intent.destination, intent.repo_pointer }) |name| {
            if (std.mem.findScalar(u8, name, 0) != null) return error.InvalidWorkspaceAddIntent;
        }
    }
};

pub const Observation = struct {
    heads: []const Id,
    registry: []const u8,
    source_checkout: Digest,
    destination_identity: Digest,
    /// True only after exact linked metadata admission for the final workspace.
    destination_ready: bool,
};

pub const Stage = union(enum) {
    materialize: u32,
    publish_destination,
    install_registry,
    publish_registration,
    retire_before,
    publish_initial,
    retire_registration,
    complete,
};

pub fn stage(intent: Intent, observed: Observation) Error!Stage {
    try intent.validate();
    if (!std.mem.eql(u8, &intent.source_checkout, &observed.source_checkout) or
        !std.mem.eql(u8, &intent.destination_identity, &observed.destination_identity)) return error.WorkspaceAddDiverged;
    const registry_before = std.mem.eql(u8, intent.registry_before, observed.registry);
    const registry_after = std.mem.eql(u8, intent.registry_after, observed.registry);

    if (observed.heads.len == 1 and same(observed.heads[0], intent.before)) {
        if (intent.cursor < intent.actions) {
            if (!registry_before or observed.destination_ready) return error.WorkspaceAddDiverged;
            return .{ .materialize = intent.cursor };
        }
        if (!observed.destination_ready) {
            if (!registry_before) return error.WorkspaceAddDiverged;
            return .publish_destination;
        }
        if (registry_before) return .install_registry;
        if (registry_after) return .publish_registration;
        return error.WorkspaceAddDiverged;
    }
    if (intent.cursor != intent.actions or !observed.destination_ready or !registry_after) return error.WorkspaceAddDiverged;
    if (observed.heads.len == 1 and same(observed.heads[0], intent.registration)) return .publish_initial;
    if (observed.heads.len == 1 and same(observed.heads[0], intent.initial)) return .complete;
    if (twoHeads(observed.heads, intent.before, intent.registration)) return .retire_before;
    if (twoHeads(observed.heads, intent.registration, intent.initial)) return .retire_registration;
    return error.WorkspaceAddDiverged;
}

fn twoHeads(heads: []const Id, first: Id, second: Id) bool {
    if (heads.len != 2) return false;
    return (same(heads[0], first) and same(heads[1], second)) or (same(heads[0], second) and same(heads[1], first));
}

fn same(lhs: Id, rhs: Id) bool {
    return std.mem.eql(u8, &lhs, &rhs);
}

fn put(bytes: []u8, at: *usize, data: []const u8) void {
    @memcpy(bytes[at.*..][0..data.len], data);
    at.* += data.len;
}

fn uint(bytes: []u8, at: *usize, value: u32) void {
    std.mem.writeInt(u32, bytes[at.*..][0..4], value, .little);
    at.* += 4;
}

fn take(bytes: []const u8, at: *usize, comptime n: usize) *const [n]u8 {
    const start = at.*;
    at.* += n;
    return bytes[start..][0..n];
}

test "workspace-add recovery admits only the staged destination, registry and two operation advances" {
    const allocator = std.testing.allocator;
    const first: Id = @splat(1);
    const second: Id = @splat(2);
    const third: Id = @splat(3);
    const initial: Intent = .{
        .before = first,
        .registration = second,
        .initial = third,
        .source_checkout = @splat(4),
        .destination_identity = @splat(5),
        .workspace = "lane",
        .destination = "/project/lane",
        .repo_pointer = "../../.jj/repo",
        .actions = 1,
        .registry_before = "original",
        .registry_after = "updated",
    };
    const bytes = try initial.encode(allocator);
    defer allocator.free(bytes);
    const decoded = try Intent.decode(bytes);
    try std.testing.expectEqualStrings(initial.repo_pointer, decoded.repo_pointer);
    try std.testing.expectError(error.InvalidWorkspaceAddIntent, Intent.decode(bytes[0 .. bytes.len - 1]));
    var observed: Observation = .{
        .heads = &.{first},
        .registry = initial.registry_before,
        .source_checkout = initial.source_checkout,
        .destination_identity = initial.destination_identity,
        .destination_ready = false,
    };
    try std.testing.expectEqual(@as(u32, 0), (try stage(decoded, observed)).materialize);
    const done = try decoded.confirmed(0);
    try std.testing.expect((try stage(done, observed)) == .publish_destination);
    observed.destination_ready = true;
    try std.testing.expect((try stage(done, observed)) == .install_registry);
    observed.registry = initial.registry_after;
    try std.testing.expect((try stage(done, observed)) == .publish_registration);
    observed.heads = &.{ second, first };
    try std.testing.expect((try stage(done, observed)) == .retire_before);
    observed.heads = &.{second};
    try std.testing.expect((try stage(done, observed)) == .publish_initial);
    observed.heads = &.{ second, third };
    try std.testing.expect((try stage(done, observed)) == .retire_registration);
    observed.heads = &.{third};
    try std.testing.expect((try stage(done, observed)) == .complete);
    observed.registry = "unexpected";
    try std.testing.expectError(error.WorkspaceAddDiverged, stage(done, observed));
    observed.registry = initial.registry_after;
    observed.destination_identity[0] ^= 1;
    try std.testing.expectError(error.WorkspaceAddDiverged, stage(done, observed));
}
