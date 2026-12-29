const std = @import("std");
const action = @import("markdown_action.zig");
const seat_host = @import("markdown_seat.zig");
const capability = @import("../capability.zig");
const chain = @import("../codemode/chain.zig");
const runner = @import("../codemode/runner.zig");
const storage = @import("../engine_store.zig");
const keys = @import("../keys.zig");
const model = @import("../model.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const url = "http://127.0.0.1:29001/v1/chat/completions";
const model_id = "synthetic-model";

const Peer = struct {
    sends: usize = 0,
    reads: usize = 0,
    closes: usize = 0,
    offset: usize = 0,
    clock: i64 = 500,
    store: ?runs.RunStore = null,
    cancel: ?[]const u8 = null,
    const output =
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"synthetic source\"}}]}\n\n" ++
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" ++
        "data: [DONE]\n\n";

    fn now(context: ?*anyopaque, _: Io) i64 {
        const peer: *Peer = @ptrCast(@alignCast(context.?));
        return peer.clock;
    }

    fn permission(_: ?*anyopaque, _: Io, id: []const u8, target: []const u8) model.route.RuntimeError!void {
        if (!std.mem.eql(u8, id, model_id) or !std.mem.eql(u8, target, url)) return error.PermissionDenied;
    }

    fn sign(_: ?*anyopaque, _: Allocator, _: Io, _: *const model.route.PreparedRequest) model.route.RuntimeError![]const model.route.Header {
        return &.{.{ .name = "authorization", .value = "Bearer synthetic-fixture-token" }};
    }

    fn send(context: ?*anyopaque, io: Io, request: model.route.Request, timeout: Io.Timeout) model.route.RuntimeError!model.route.Response {
        const peer: *Peer = @ptrCast(@alignCast(context.?));
        try permission(null, io, request.public.modelId, request.public.url);
        const budget = timeout.toDurationFromNow(io) orelse return error.CallTimeout;
        if (budget.raw.nanoseconds > Io.Duration.fromMilliseconds(500).nanoseconds) return error.CallTimeout;
        if (request.signed.len != 1 or std.mem.find(u8, request.public.body, "\"model\":\"synthetic-model\"") == null)
            return error.PermissionDenied;
        peer.sends += 1;
        peer.offset = 0;
        if (peer.cancel) |id| _ = peer.store.?.requestCancel(id, peer.clock) catch return error.GrantStoreError;
        return .{ .context = peer, .status = 200, .read = read, .close = close };
    }

    fn read(context: ?*anyopaque, _: Io, buffer: []u8, _: Io.Timeout) model.route.RuntimeError!usize {
        const peer: *Peer = @ptrCast(@alignCast(context.?));
        peer.reads += 1;
        const length = @min(output.len - peer.offset, buffer.len);
        @memcpy(buffer[0..length], output[peer.offset..][0..length]);
        peer.offset += length;
        return length;
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const peer: *Peer = @ptrCast(@alignCast(context.?));
        peer.closes += 1;
    }

    fn releaseFailed(_: ?*anyopaque, _: storage.StoreError) void {}

    fn noTools(_: ?*anyopaque, _: Io, _: chain.Authorization) chain.AuthorizeError!void {
        return error.Denied;
    }

    fn noInterpreter(_: *const anyopaque, _: Allocator, _: Io, _: runner.Script, _: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        return error.RunnerUnavailable;
    }
};

test "configured seat checks the exact model grant and fence before provider I/O" {
    if (@import("builtin").os.tag != .linux and @import("builtin").os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const records: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var peer: Peer = .{};
    const store: runs.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = records.service(),
        .digest = .standard,
        .clock = .{ .context = &peer, .now_ms = Peer.now },
    };
    peer.store = store;
    var tools = try chain.catalog.Catalog.make(allocator, .standard, &.{});
    defer tools.deinit();
    var seat: seat_host.One = .{
        .name = "fixture",
        .model_id = model_id,
        .execution_digest = @splat('a'),
        .store = store,
        .route = .{
            .id = "fixture",
            .provider_name = "synthetic",
            .protocol = model.openai_chat.standard.protocol(),
            .endpoint_options = .{ .url = url },
            .permission = .{ .context = null, .check = Peer.permission },
            .auth = .{ .context = null, .sign = Peer.sign },
            .transport = .{ .context = &peer, .send = Peer.send },
        },
        .outcomes = .{
            .allocator = allocator,
            .io = io,
            .digest = .standard,
            .store = records.service(),
            .observer = .{ .context = null, .releaseFailed = Peer.releaseFailed },
        },
        .credentials = &.{.init("synthetic-fixture-token")},
        .interpreter = .{
            .interpreter = .{ .context = &peer, .run_fn = Peer.noInterpreter },
            .store = records.service(),
            .catalog = &tools,
            .authorize = .{ .context = null, .check = Peer.noTools },
            .digest = .standard,
        },
    };
    var denied = try capability.CapabilitySet.fromPatterns(allocator, &.{});
    defer denied.deinit();
    var granted = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("model:call:http://127.0.0.1:29001/synthetic-model")});
    defer granted.deinit();
    const id = "model-fence-fixture";
    const owner: runs.OwnerId = .{ .host_id = "fixture", .pid = 7, .nonce = "fixture-owner" };
    try store.create(id, "{}");
    try std.testing.expectEqual(.activated, try store.claimAndOwn(id, .{}, owner, peer.clock, null));
    var row = try store.get(id);
    defer row.deinit();
    var request: action.Request = .{
        .execution_id = id,
        .step = try keys.deriveKey(arena, .standard, .{ .string = "seat-fixture" }),
        .attempt = 1,
        .lease_until_ms = 1000,
        .fence = .{ .owner = owner, .revision = row.revision },
        .flow = "fixture",
        .seats = &.{"fixture"},
        .prompt = "Synthetic action",
        .resume_value = null,
        .authority = &denied,
    };
    const service = seat.service();
    try std.testing.expectError(error.CapabilityOutsideGrant, service.resolve(service.context, arena, io, request));
    request.authority = &granted;
    const selected = try service.resolve(service.context, arena, io, request);
    try std.testing.expectEqualStrings(model_id, selected.model);

    const first = try selected.author.propose(selected.author.context, arena, io, .{
        .id = id,
        .frame = 0,
        .task = request.prompt,
        .tools = &.{},
        .prior_rejection = null,
        .remaining_ms = 500,
    });
    defer arena.free(first.source_reply);
    try std.testing.expectEqualStrings("synthetic source", first.source_reply);
    try std.testing.expectEqual(@as(usize, 1), peer.sends);
    try std.testing.expectEqual(@as(usize, 1), peer.closes);
    const reads = peer.reads;
    peer.cancel = id;
    try std.testing.expectError(error.ToolDenied, selected.author.propose(selected.author.context, arena, io, .{
        .id = id,
        .frame = 1,
        .task = request.prompt,
        .tools = &.{},
        .prior_rejection = null,
        .remaining_ms = 500,
    }));
    try std.testing.expectEqual(@as(usize, 2), peer.sends);
    try std.testing.expectEqual(reads, peer.reads);
    try std.testing.expectEqual(@as(usize, 2), peer.closes);
}
