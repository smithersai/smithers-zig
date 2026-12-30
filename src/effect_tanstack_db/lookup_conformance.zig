const std = @import("std");
const db = @import("../effect_tanstack_db.zig");
const t = std.testing;

const Shown = struct { id: []const u8, draftId: ?[]const u8 };
const Draft = struct { id: []const u8, request: []const u8 };
const Selection = db.Collection(Shown);
const Drafts = db.Collection(Draft);
const Selected = db.Lookup(Shown, Draft, selectedKey);
const shown_codec = db.JsonCodec(Shown, shownId, validShown);
const draft_codec = db.JsonCodec(Draft, draftId, validDraft);

fn key(id: []const u8) db.Key {
    return .{ .string = id };
}

fn shownId(row: Shown) db.Key {
    return key(row.id);
}

fn selectedKey(row: Shown) ?db.Key {
    return key(row.draftId orelse return null);
}

fn draftId(row: Draft) db.Key {
    return key(row.id);
}

fn validShown(_: Shown) bool {
    return true;
}

fn validDraft(row: Draft) bool {
    return row.request.len != 0;
}

const choose_first = "{\"id\":\"tab\",\"draftId\":\"first\"}";
const choose_second = "{\"id\":\"tab\",\"draftId\":\"second\"}";
const choose_none = "{\"id\":\"tab\",\"draftId\":null}";
const first = "{\"id\":\"first\",\"request\":\"Say hello\"}";
const second = "{\"id\":\"second\",\"request\":\"Say goodbye\"}";
const edited = "{\"id\":\"first\",\"request\":\"Revised\"}";

fn revise(id: []const u8, value: []const u8) db.Mutation {
    return .{ .update = .{ .key = key(id), .value = value } };
}

fn expectNext(cursor: *Selected.Watch, request: ?[]const u8) !void {
    var snapshot = (try cursor.next()) orelse return error.MissingPublication;
    defer snapshot.deinit();
    if (request) |text| {
        const pair = snapshot.pair orelse return error.MissingMatch;
        try t.expectEqualStrings(text, pair.right.request);
        try t.expectEqualStrings(pair.left.draftId.?, pair.right.id);
    } else try t.expect(snapshot.pair == null);
    try t.expect(try cursor.next() == null);
}

test "TanStack lookup isolates both overlays and restores a deleted target on rollback" {
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, draft_codec, .{}, &.{ first, second })).ok;
    defer drafts.deinit();
    const visible = try Selected.watch(t.allocator, &shown, &drafts, .{ .view = .optimistic });
    defer visible.deinit() catch unreachable;
    const settled = try Selected.watch(t.allocator, &shown, &drafts, .{});
    defer settled.deinit() catch unreachable;
    try expectNext(visible, "Say hello");
    try expectNext(settled, "Say hello");

    const left = (try shown.prepare(&.{revise("tab", choose_second)})).ok;
    try expectNext(visible, "Say goodbye");
    const right = (try drafts.delete(&.{key("second")})).ok;
    try expectNext(visible, null);
    try t.expect(try settled.next() == null);
    _ = try drafts.rollback(right, error.WriteRejected);
    try expectNext(visible, "Say goodbye");
    try t.expect(try settled.next() == null);
    try t.expectEqual(.persisted, try shown.persist(t.io, left));
    try expectNext(settled, "Say goodbye");
    try t.expect(try visible.next() == null);
}

test "TanStack lookup follows the selected draft through initial sync, editing, switching and deletion" {
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, draft_codec, .{}, &.{})).ok;
    defer drafts.deinit();
    const cursor = try Selected.watch(t.allocator, &shown, &drafts, .{});
    defer cursor.deinit() catch unreachable;
    try expectNext(cursor, null);
    try t.expectEqual(.persisted, try drafts.commitSource(t.io, &.{.{ .insert = first }}));
    try expectNext(cursor, "Say hello");
    try t.expectEqual(.persisted, try drafts.commitSource(t.io, &.{revise("first", edited)}));
    try expectNext(cursor, "Revised");
    try t.expectEqual(.persisted, try drafts.commitSource(t.io, &.{.{ .insert = second }}));
    try expectNext(cursor, "Revised");
    try t.expectEqual(.persisted, try shown.commitSource(t.io, &.{revise("tab", choose_second)}));
    try expectNext(cursor, "Say goodbye");
    try t.expectEqual(.persisted, try drafts.commitSource(t.io, &.{.{ .delete = key("second") }}));
    try expectNext(cursor, null);

    try t.expectEqual(.persisted, try shown.commitSource(t.io, &.{revise("tab", choose_first)}));
    try t.expectEqual(.persisted, try shown.commitSource(t.io, &.{revise("tab", choose_none)}));
    try expectNext(cursor, null);
}

test "TanStack lookup skips null and missing references and owns data after both sources close" {
    var held = blk: {
        const absent = "{\"id\":\"no-target\",\"draftId\":\"gone\"}";
        const present = "{\"id\":\"has-target\",\"draftId\":\"first\"}";
        var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{ choose_none, absent, present })).ok;
        defer shown.deinit();
        var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, draft_codec, .{}, &.{first})).ok;
        defer drafts.deinit();
        const cursor = try Selected.watch(t.allocator, &shown, &drafts, .{});
        defer cursor.deinit() catch unreachable;
        var result = (try cursor.next()).?;
        errdefer result.deinit();
        try t.expectEqual(.persisted, try drafts.commitSource(t.io, &.{revise("first", edited)}));
        try expectNext(cursor, "Revised");
        break :blk result;
    };
    defer held.deinit();
    try t.expectEqualStrings("has-target", held.pair.?.left.id);
    try t.expectEqualStrings("first", held.pair.?.left.draftId.?);
    try t.expectEqualStrings("Say hello", held.pair.?.right.request);
    try t.expectEqual(0, held.left_version);
    try t.expectEqual(0, held.right_version);
}

test "TanStack lookup limits the combined bytes and a failed cursor read remains pending" {
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, draft_codec, .{}, &.{first})).ok;
    defer drafts.deinit();
    const size = shown.rowBytes(key("tab"), .committed).?.len + drafts.rowBytes(key("first"), .committed).?.len;
    var exact = try Selected.read(t.allocator, &shown, &drafts, .{ .result_bytes = size });
    defer exact.deinit();
    try t.expect(exact.pair != null);
    try t.expectError(error.ResultLimit, Selected.read(t.allocator, &shown, &drafts, .{ .result_bytes = 1 }));
    const cursor = try Selected.watch(t.allocator, &shown, &drafts, .{ .result_bytes = size - 1 });
    defer cursor.deinit() catch unreachable;
    try t.expectError(error.ResultLimit, cursor.next());
    try t.expectError(error.ResultLimit, cursor.next());
    try t.expectEqual(.persisted, try drafts.commitSource(t.io, &.{revise("first", edited)}));
    var latest = (try cursor.next()).?;
    defer latest.deinit();
    try t.expectEqualStrings("Revised", latest.pair.?.right.request);
    try t.expectEqual(drafts.committedVersion(), latest.right_version);
    try t.expectEqualStrings("Say hello", exact.pair.?.right.request);
}

const DuringCallback = struct {
    cursor: *Selected.Watch,
    refused: bool = false,

    fn tryClose(context: ?*anyopaque, _: u64) void {
        const self: *DuringCallback = @ptrCast(@alignCast(context.?));
        self.cursor.deinit() catch |err| {
            self.refused = err == error.Busy;
        };
    }
};

test "TanStack lookup refuses partial closure during the second source's callback" {
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, draft_codec, .{}, &.{first})).ok;
    defer drafts.deinit();
    const cursor = try Selected.watch(t.allocator, &shown, &drafts, .{});
    var check = DuringCallback{ .cursor = cursor };
    const observer = try drafts.subscribeCommitted(.{ .context = &check, .publish = DuringCallback.tryClose }, true);
    try t.expect(check.refused);
    try t.expect(try drafts.unsubscribe(observer));
    try expectNext(cursor, "Say hello");
    try t.expectEqual(.persisted, try shown.commitSource(t.io, &.{revise("tab", choose_none)}));
    try expectNext(cursor, null);
    try cursor.deinit();
    try t.expectEqual(0, drafts.listeners.items.len);
    try t.expectEqual(0, shown.listeners.items.len);
}

test "TanStack lookup rolls back registration when the second source has no capacity" {
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, draft_codec, .{ .listeners = 0 }, &.{})).ok;
    defer drafts.deinit();
    for ([_]db.View{ .optimistic, .committed }) |view| {
        try t.expectError(error.SubscriptionLimit, Selected.watch(t.allocator, &shown, &drafts, .{ .view = view }));
        try t.expectEqual(0, shown.listeners.items.len);
    }
}

fn allocationFailure(allocator: std.mem.Allocator) !void {
    var shown = (try Selection.local(allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(allocator, .{ .id = "drafts" }, draft_codec, .{}, &.{first})).ok;
    defer drafts.deinit();
    const cursor = try Selected.watch(allocator, &shown, &drafts, .{});
    defer cursor.deinit() catch unreachable;
    var found = (try cursor.next()).?;
    defer found.deinit();
    try t.expectEqualStrings("Say hello", found.pair.?.right.request);
}

test "TanStack lookup releases subscription and snapshot allocations on every failure" {
    try t.checkAllAllocationFailures(t.allocator, allocationFailure, .{});
}

fn numericDraft(_: Draft) db.Key {
    return .{ .number = 0 };
}

fn numericReference(_: Shown) ?db.Key {
    return .{ .number = -0.0 };
}

fn invalidReference(_: Shown) ?db.Key {
    return .{ .number = std.math.nan(f64) };
}

test "TanStack lookup preserves key types, signed zero and invalid reference errors" {
    const zero = "{\"id\":\"tab\",\"draftId\":\"0\"}";
    const numeric_codec = db.JsonCodec(Draft, numericDraft, validDraft);
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{zero})).ok;
    defer shown.deinit();
    var drafts = (try Drafts.local(t.allocator, .{ .id = "drafts" }, numeric_codec, .{}, &.{first})).ok;
    defer drafts.deinit();
    var text = try Selected.read(t.allocator, &shown, &drafts, .{});
    defer text.deinit();
    try t.expect(text.pair == null);
    var number = try db.Lookup(Shown, Draft, numericReference).read(t.allocator, &shown, &drafts, .{});
    defer number.deinit();
    try t.expectEqualStrings("Say hello", number.pair.?.right.request);
    try t.expectError(error.InvalidKey, db.Lookup(Shown, Draft, invalidReference).read(t.allocator, &shown, &drafts, .{}));
}

test "TanStack lookup can watch one collection in both roles" {
    const linked = "{\"id\":\"first\",\"draftId\":null}";
    const Link = db.Lookup(Shown, Shown, selectedKey);
    var shown = (try Selection.local(t.allocator, .{ .id = "shown" }, shown_codec, .{}, &.{choose_first})).ok;
    defer shown.deinit();
    const cursor = try Link.watch(t.allocator, &shown, &shown, .{});
    var start = (try cursor.next()).?;
    defer start.deinit();
    try t.expect(start.pair == null);
    try t.expectEqual(.persisted, try shown.commitSource(t.io, &.{.{ .insert = linked }}));
    var match = (try cursor.next()).?;
    defer match.deinit();
    try t.expectEqualStrings("tab", match.pair.?.left.id);
    try t.expectEqualStrings("first", match.pair.?.right.id);
    try t.expect(try cursor.next() == null);
    try cursor.deinit();
    try t.expectEqual(0, shown.listeners.items.len);
}
