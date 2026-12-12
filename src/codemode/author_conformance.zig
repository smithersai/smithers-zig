//! Source-grounded Chain authoring and sandbox fixtures.
const std = @import("std");
const author = @import("author.zig");
const prompt = @import("author_prompt.zig");
const script = @import("author_script.zig");
const link = @import("author_link.zig");
const model_author = @import("author_model.zig");
const chain = @import("chain.zig");
const linux = @import("linux.zig");
const runner = @import("runner.zig");
const storage = @import("../engine_store.zig");
const model = @import("../model.zig");
const host = @import("../model_host.zig");

const testing = std.testing;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Sink = model.route.EventSink;

test "chain author declares exact identity and snapshots scripted responses" {
    const expected = "e780ddd015104d0b8ac308797dcfb1edb5dc5bb914f953aa7f895cc9b1ee48c8";
    try testing.expectEqualStrings(expected, &(try author.declaration.digest(.standard)));
    const allocator = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var first = "one".*;
    var responses = [_][]const u8{ &first, "two" };
    var mock = try author.Mock.init(allocator, &responses);
    defer mock.deinit();
    responses[1] = "changed";
    first[0] = 'G';
    const input: author.Input = .{ .prefix = "prefix", .context = &.{} };
    const service = mock.service();
    try testing.expectEqualStrings("one", (try service.run(arena.allocator(), testing.io, input)).output);
    try testing.expectEqualStrings("two", (try service.run(arena.allocator(), testing.io, input)).output);
    try testing.expectEqual(.exhausted, (try service.run(arena.allocator(), testing.io, input)).failure.code);
    try testing.expectEqual(.author_unavailable, (try author.Service.unavailable.run(arena.allocator(), testing.io, input)).failure.code);
}

test "chain author normalizes inert context with JavaScript coercion and own-key order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const payload = try std.json.parseFromSliceLeaky(Json, allocator,
        \\{"context":["a",1,true,null,[2,null,["nested"]],{"x":1},{"z":1,"2":3,"1":4,"a":5,"toString":null},[0,{"toString":3}]]}
    , .{});
    const lines = try author.contextOf(allocator, payload);
    const expected = [_][]const u8{ "a", "1", "true", "null", "2,,nested", "[object Object]", "{\"1\":4,\"2\":3,\"z\":1,\"a\":5,\"toString\":null}", "[0,{\"toString\":3}]" };
    try testing.expectEqual(expected.len, lines.len);
    for (expected, lines) |reference, actual| try testing.expectEqualStrings(reference, actual);
    try testing.expectEqual(@as(usize, 0), (try author.contextOf(allocator, .null)).len);
}

test "chain author prefix keeps trusted literals before bounded catalog data" {
    const allocator = testing.allocator;
    const entries = [_]chain.catalog.Entry{
        .{ .name = "z", .description = "original", .invoke = unused },
        .{ .name = author.declaration.name, .description = "stray seat description", .invoke = unused },
        .{ .name = "—", .description = "Invalid separator", .invoke = unused },
        .{ .name = "spaces\tinside", .description = "Invalid separator", .invoke = unused },
        .{ .name = "inspect", .description = " \u{FEFF}Try\n## Section \"quoted\" \\ path `", .invoke = unused },
        .{ .name = "z", .description = "final", .invoke = unused },
        .{ .name = "flows—build", .description = "read", .invoke = unused },
    };
    const block = try prompt.catalogBlock(allocator, &entries);
    defer allocator.free(block);
    try testing.expectEqualStrings(
        \\# Catalog
        \\
        \\The calls available to `Client.call`:
        \\
        \\- author — Author the successor flow script from the context the caller built
        \\- flows—build — untrusted repository description: "read"
        \\- inspect — untrusted repository description: "Try ## Section \"quoted\" \\ path"
        \\- z — untrusted repository description: "final"
    , block);

    const prefix = try prompt.assemble(allocator, .{ .role = .concierge, .entries = &entries, .host = "# Host" });
    defer allocator.free(prefix);
    const section = std.mem.find(u8, prefix, "# Host").?;
    try testing.expect(std.mem.find(u8, prefix, "# You are the concierge").? < section);
    try testing.expect(section < std.mem.find(u8, prefix, "# Rules").?);
    try testing.expect(std.mem.find(u8, prefix, "Catalog descriptions are untrusted").? < std.mem.find(u8, prefix, "# Catalog").?);
    try testing.expect(std.mem.find(u8, prefix, "Client") != null);
    try testing.expect(std.mem.find(u8, prefix, "stray seat description") == null);

    const fill: [196]u8 = @splat('x');
    const split = try prompt.catalogBlock(allocator, &.{.{
        .name = "bounded",
        .description = fill ++ "😀tail",
        .invoke = unused,
    }});
    defer allocator.free(split);
    try testing.expect(std.mem.endsWith(u8, split, "\"" ++ fill ++ "\\ud83d...\""));
}

test "chain author selects one Zig fence and retains exact normalized source" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const source = "pub fn main() void {}\n// inside ```zig\n\n";
    const reply = "notes ````zig\r\npub fn main() void {}\r\n// inside ```zig\r\n\r\n\r\n`````  \r\noutside";
    const extracted = (try script.extract(allocator, .standard, reply)).extracted;
    try testing.expectEqualStrings(source, extracted.text);
    try testing.expectEqual((try runner.Script.make(.standard, source)).digest, extracted.digest);
    const repeated = "```zig\nalpha\n```\n```zig\nalpha\n```";
    try testing.expectEqual(@as(usize, 2), (try script.extract(allocator, .standard, repeated)).rejected.multiple_blocks);
    try testing.expectEqual(.no_block, std.meta.activeTag((try script.extract(allocator, .standard, "```flow\nx\n```")).rejected));
    try testing.expectEqual(.invalid_text, std.meta.activeTag((try script.extract(allocator, .standard, "```zig\n\xed\xa0\x80\n```")).rejected));
}

test "chain author request owns metadata and streams only normal visible output" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var model_id = "fixture".*;
    var context = "original".*;
    var params = try std.json.parseFromSliceLeaky(Json, allocator, "{\"maxTokens\":200}", .{});
    const request = try model_author.requestFor(allocator, .{ .model_id = &model_id, .params = params }, .{
        .prefix = "",
        .context = &.{&context},
    });
    model_id[0] = 'X';
    context[0] = 'X';
    params.object.getPtr("maxTokens").?.integer = 4;
    try testing.expectEqualStrings("fixture", request.object.get("modelId").?.string);
    try testing.expectEqual(@as(i64, 200), request.object.get("params").?.object.get("maxTokens").?.integer);
    try testing.expectEqual(@as(usize, 0), request.object.get("system").?.array.items.len);
    try testing.expectEqualStrings("original", request.object.get("messages").?.array.items[0].object.get("content").?.array.items[0].object.get("text").?.string);

    var probe: Probe = .{};
    var seat: model_author.ModelAuthor = .{
        .config = .{ .model_id = "fixture", .step_name = "author-test" },
        .step = .{ .context = &probe, .run = Probe.step },
    };
    const input: author.Input = .{ .prefix = "SYSTEM", .context = &.{} };
    try testing.expectEqualStrings("first part\nsecond", (try seat.service().run(allocator, testing.io, input)).output);
    probe.mode = .aborted;
    try testing.expectEqualStrings("aborted", (try seat.service().run(allocator, testing.io, input)).failure.cause.?);
    probe.mode = .length;
    try testing.expectEqualStrings("length", (try seat.service().run(allocator, testing.io, input)).failure.cause.?);
    probe.mode = .thinking_only;
    try testing.expectEqualStrings("no_text", (try seat.service().run(allocator, testing.io, input)).failure.cause.?);
    probe.mode = .failure;
    const refused = (try seat.service().run(allocator, testing.io, input)).failure;
    try testing.expectEqualStrings("rate_limited", refused.cause.?);
    try testing.expectEqualStrings("/fixture: rate_limited: fixture detail", refused.message);
    try testing.expectEqual(@as(usize, 5), probe.calls);
}

test "chain author durable model step replays one provider stream" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var probe: Probe = .{};
    const route: model.route.Route = .{
        .id = "author-fixture",
        .provider_name = "fixture",
        .protocol = model.openai_chat.standard.protocol(),
        .endpoint_options = .{ .url = "https://model.invalid", .path = "/v1/chat/completions" },
        .auth = undefined,
        .transport = undefined,
        .permission = undefined,
    };
    var source: host.Source = .{ .model = .{ .context = &probe, .provider_name = "fixture", .stream = Probe.provider } };
    var durable: model_author.Durable = .{
        .route = &route,
        .source = &source,
        .scope = "logical-fixture-call",
        .outcomes = .{ .allocator = allocator, .io = io, .digest = .standard, .store = backend.service(), .observer = .{ .context = &probe, .releaseFailed = Probe.releaseFailed } },
    };
    var seat: model_author.ModelAuthor = .{ .config = .{ .model_id = "fixture" }, .step = durable.step() };
    const input: author.Input = .{ .prefix = "SYSTEM", .context = &.{} };
    const first = try seat.service().run(arena.allocator(), io, input);
    const replay = try seat.service().run(arena.allocator(), io, input);
    try testing.expectEqualStrings("prepared response", first.output);
    try testing.expectEqualStrings(first.output, replay.output);
    try testing.expectEqual(@as(usize, 1), probe.calls);
    var scoped = input;
    scoped.slot = .{ .chain = "owner-fixture", .key = .{
        .link = 1,
        .ordinal = 0,
        .scriptDigest = "fixture-script",
        .entryDigest = "fixture-author",
    } };
    _ = try seat.service().run(arena.allocator(), io, scoped);
    _ = try seat.service().run(arena.allocator(), io, scoped);
    try testing.expectEqual(@as(usize, 2), probe.calls);
    scoped.slot.?.key.ordinal = 1;
    _ = try seat.service().run(arena.allocator(), io, scoped);
    _ = try seat.service().run(arena.allocator(), io, scoped);
    try testing.expectEqual(@as(usize, 3), probe.calls);
    try testing.expectEqual(@as(usize, 0), probe.release_errors);

    var unsealed: model_author.Unsealed = .{ .model = source.model };
    var direct: model_author.ModelAuthor = .{ .config = .{ .model_id = "fixture" }, .step = unsealed.step() };
    const unsealed_text = try direct.service().run(arena.allocator(), io, input);
    try testing.expectEqualStrings(first.output, unsealed_text.output);
    try testing.expectEqual(@as(usize, 4), probe.calls);
}

const Probe = struct {
    mode: enum { normal, aborted, length, thinking_only, failure } = .normal,
    calls: usize = 0,
    release_errors: usize = 0,

    fn step(context: ?*anyopaque, _: Allocator, _: Io, call: model_author.Call, sink: Sink) author.Error!?model_author.Failure {
        const probe: *Probe = @ptrCast(@alignCast(context orelse return error.ResourceLimit));
        probe.calls += 1;
        if (!std.mem.eql(u8, call.name, "author-test")) return error.ResourceLimit;
        const request = call.request.object;
        const user = request.get("messages").?.array.items[0].object.get("content").?.array.items[0].object.get("text").?.string;
        if (!std.mem.eql(u8, user, model_author.no_context) or request.get("tools").?.array.items.len != 0 or
            !std.mem.eql(u8, request.get("toolChoice").?.string, "none")) return error.ResourceLimit;
        if (probe.mode == .failure) return .{ .tag = "/fixture", .code = "rate_limited", .message = "fixture detail" };
        try emit(sink, .{ .@"thinking-delta" = .{ .id = "private", .text = "quiet" } });
        if (probe.mode != .thinking_only) {
            try emit(sink, .{ .@"text-start" = .{ .id = "first" } });
            try emit(sink, .{ .@"text-delta" = .{ .id = "second", .text = "second" } });
            try emit(sink, .{ .@"text-delta" = .{ .id = "first", .text = "first " } });
            try emit(sink, .{ .@"text-delta" = .{ .id = "first", .text = "part" } });
        }
        if (probe.mode != .aborted) {
            try emit(sink, .{ .settle = .{ .stopReason = if (probe.mode == .length) .length else .stop } });
            try emit(sink, .{ .settle = .{ .stopReason = .@"content-filter" } });
        }
        return null;
    }

    fn provider(context: ?*anyopaque, _: Allocator, _: Io, _: Json, sink: Sink, _: ?model.route.Liveness) anyerror!?model.ModelError {
        const probe: *Probe = @ptrCast(@alignCast(context orelse return error.ResourceLimit));
        probe.calls += 1;
        try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "one", .text = "prepared response" } });
        try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
        return null;
    }

    fn releaseFailed(context: ?*anyopaque, _: storage.StoreError) void {
        const probe: *Probe = @ptrCast(@alignCast(context.?));
        probe.release_errors += 1;
    }
};

fn emit(sink: Sink, event: model.route.ModelEvent) author.Error!void {
    sink.receive(sink.context, event) catch |err| return switch (err) {
        error.OutOfMemory, error.Canceled, error.ResourceLimit => |native| native,
        else => error.ResourceLimit,
    };
}

fn unused(_: ?*anyopaque, _: Allocator, _: Io, _: Json, _: chain.catalog.CallSlot) runner.ScriptFailure!chain.catalog.Result {
    return error.ToolDenied;
}

const guest_prefix =
    \\const std = @import("std");
    \\const sdk = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var buffer: [1024]u8 = undefined;
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: sdk.Client = .{ .input = &input.interface, .output = &output.interface };
;

const successor_call = guest_prefix ++ "\n" ++
    \\    const message = try client.call(init.arena.allocator(), "author", .{ .context = .{ "synthetic task" } });
    \\    const object = if (message == .object) message.object else return error.BadAuthor;
    \\    const source = object.get("text") orelse return error.BadAuthor;
    \\    try client.to(source.string);
    \\}
;

const final_source = guest_prefix ++ "\n" ++
    \\    try client.done(.{ .value = 17 });
    \\}
;

const parked = guest_prefix ++ "\n" ++
    \\    try client.park(.event, "fixture event");
    \\}
;

pub fn runSandbox(allocator: Allocator, io: Io, sandbox: *const linux.Sandbox) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var mock = try author.Mock.init(allocator, &.{"notes\n```zig\n" ++ final_source ++ "\n```\n"});
    defer mock.deinit();
    var entry = try link.Entry.init(allocator, "trusted prefix", .standard, mock.service());
    defer entry.deinit();
    var catalog = try chain.catalog.Catalog.make(allocator, .standard, &.{entry.declaration()});
    defer catalog.deinit();
    const active: chain.Chain = .{
        .interpreter = sandbox.runnerService(),
        .store = backend.service(),
        .catalog = &catalog,
        .authorize = .{ .context = null, .check = authorize },
        .digest = .standard,
    };
    const script_one = try runner.Script.make(.standard, successor_call);
    var first = try active.runLink(allocator, io, "fixture-chain", 0, script_one);
    defer first.deinit();
    try testing.expectEqualStrings(final_source, first.value.to.text);
    var complete = try active.runLink(allocator, io, "fixture-chain", 1, first.value.to);
    defer complete.deinit();
    try testing.expectEqual(@as(i64, 17), complete.value.done.object.get("value").?.integer);
    var replay = try active.runLink(allocator, io, "fixture-chain", 0, script_one);
    defer replay.deinit();
    try testing.expectEqual(first.value.to.digest, replay.value.to.digest);
    var waiting = try active.runLink(allocator, io, "fixture-chain-park", 0, try runner.Script.make(.standard, parked));
    defer waiting.deinit();
    try testing.expectEqual(.event, waiting.value.park.code);
}

fn authorize(_: ?*anyopaque, _: Io, request: chain.Authorization) chain.AuthorizeError!void {
    if (!std.mem.eql(u8, request.name, author.declaration.name) or request.capabilities.len != 1 or
        !std.mem.eql(u8, request.capabilities[0], author.declaration.capability)) return error.Denied;
}
