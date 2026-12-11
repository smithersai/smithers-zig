//! Control's planner over the actual migrated SQLite and journal services.
const std = @import("std");
const crypto = @import("../crypto.zig");
const database = @import("../database.zig");
const graph = @import("../plan.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const approval = @import("plan_approval.zig");
const author = @import("plan_write.zig");
const protocol = @import("protocol.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, history: *journal.SqliteStore, decisions: approval.Port) !void {
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const scratch = owned.allocator();
    const Fixture = struct {
        decoded: usize = 0,
        builds: usize = 0,

        fn resolve(context: ?*const anyopaque, arena: std.mem.Allocator, _: std.Io, flow: []const u8) (author.Error || error{RegistryUnavailable})!?author.Declaration {
            if (!std.mem.eql(u8, flow, "fixture-builder")) return null;
            const envelope = std.json.parseFromSliceLeaky(json.Json, arena, "{\"capabilities\":[],\"flows\":[],\"budget\":{\"tokens\":20,\"milliseconds\":50}}", .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.RegistryUnavailable,
            };
            return .{
                .context = @constCast(context),
                .envelope = envelope,
                .execution_digest = "fixture-builder-code",
                .decode = decode,
                .compile = compile,
            };
        }

        fn decode(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, input: json.Json) author.BuildError!json.Json {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.PlanningFailed));
            fixture.decoded += 1;
            const amount = json.integer(input) catch return error.InvalidInput;
            return .{ .integer = amount *| 2 };
        }

        fn compile(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, digest: crypto.Digest, id: []const u8, input: json.Json) author.BuildError!author.Handoff {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.PlanningFailed));
            fixture.builds += 1;
            var statuses: json.Object = .empty;
            try statuses.put(arena, "step", .{ .string = "cached" });
            return .{
                .plan = graph.compile(arena, digest, .{
                    .plan_id = id,
                    .flow = "fixture-builder",
                    .nodes = &.{.{ .id = "step", .material = .{ .body = input } }},
                }) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.PlanningFailed,
                },
                .statuses = statuses,
            };
        }

        fn sabotage(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "CREATE TRIGGER fail_plan BEFORE INSERT ON flows_journal_events WHEN NEW.event_type='control.plan.created' " ++
                    "BEGIN SELECT RAISE(ABORT,'fixture'); END",
                &.{},
                null,
            );
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_plan", &.{}, null);
        }
    };
    var fixture: Fixture = .{};
    const service: author.SqliteService = .{
        .history = history,
        .registry = .{ .context = &fixture, .resolve = Fixture.resolve },
        .digest = .standard,
        .redactor = .structural,
    };
    const port = service.service();
    const value = try std.json.parseFromSliceLeaky(json.Json, scratch, "{\"flowId\":\"fixture-builder\",\"input\":7,\"budget\":{\"tokens\":30},\"idempotencyKey\":\"planned-once\"}", .{});
    const input = try author.Input.decode(scratch, value);
    var invalid = input;
    invalid.flow = "unknown";
    try std.testing.expect((try port.plan(port.context, scratch, io, invalid)).fail == .FlowNotFound);
    invalid = input;
    invalid.payload = .null;
    try std.testing.expect((try port.plan(port.context, scratch, io, invalid)).fail == .InvalidInput);
    try std.testing.expectEqual(@as(usize, 0), fixture.builds);

    try history.writer.write(.{ .context = null, .run = Fixture.sabotage });
    try std.testing.expect((try port.plan(port.context, scratch, io, input)).fail == .PersistenceError);
    try history.writer.write(.{ .context = null, .run = Fixture.repair });
    const card = (try port.plan(port.context, scratch, io, input)).card.object;
    try std.testing.expectEqualStrings("plan-1", try json.field(card, "planId"));
    try std.testing.expectEqualStrings("14", try json.field(card, "inputSummary"));
    const ceiling = card.get("envelope").?.object.get("budget").?.object;
    try std.testing.expectEqual(@as(i64, 30), try json.integer(ceiling.get("tokens").?));
    try std.testing.expectEqual(@as(i64, 50), try json.integer(ceiling.get("milliseconds").?));
    try std.testing.expectEqualStrings("cached", try json.field(card.get("nodes").?.array.items[0].object, "status"));
    const id = try json.field(card, "digest");
    const material = try json.field(card.get("plan").?.object, "digest");
    const independent = try std.fmt.allocPrint(scratch, "{{\"deployClass\":false,\"envelope\":{{\"budget\":{{\"milliseconds\":50,\"tokens\":30}},\"capabilities\":[],\"flows\":[]}},\"executionDigest\":\"fixture-builder-code\",\"flowId\":\"fixture-builder\",\"input\":14,\"persistedPlan\":\"{s}\"}}", .{material});
    const computed = try crypto.Digest.standard.digest(independent);
    try std.testing.expectEqualStrings(&computed, id);
    const retry = (try port.plan(port.context, scratch, io, input)).card.object;
    try std.testing.expectEqualStrings(id, try json.field(retry, "digest"));
    try std.testing.expectEqual(@as(usize, 2), fixture.builds);
    invalid = input;
    invalid.payload = .{ .integer = 8 };
    try std.testing.expect((try port.plan(port.context, scratch, io, invalid)).fail == .InvalidInput);

    const principal: protocol.Principal = .{ .actor = .{ .id = "local", .kind = "operator" }, .stamped_at = 0 };
    const vote = try approval.Input.decode(scratch, card.get("approval").?, principal, .approved);
    try std.testing.expectEqualStrings("Accepted", try json.field((try decisions.decide(decisions.context, scratch, io, vote)).receipt.object, "_tag"));
    const log: journal.Journal = .{ .io = io, .store = history.service(), .digest = .standard, .redactor = .structural };
    var entries = try log.entries(allocator, .{ .run_id = "plan:plan-1", .limit = 10 });
    defer entries.deinit();
    try std.testing.expectEqual(@as(usize, 2), entries.entries.len);
    try std.testing.expectEqualStrings("control.plan.created", entries.entries[0].event_type);
    try std.testing.expectEqualStrings("control.approval.approved", entries.entries[1].event_type);
}
