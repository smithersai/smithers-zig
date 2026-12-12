//! Run-scoped durable recorder for a harness's opening memory snapshot.
const std = @import("std");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const wire = @import("../plan/wire.zig");
const dispatch = @import("../plan/dispatch_identity.zig");
const engine = @import("../engine_store.zig");
const snapshot = @import("../memory/snapshot.zig");
const source = @import("../memory/source.zig");
const memo = @import("../memory/source_memo.zig");
const memory = @import("../memory/model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = source.Error;
const name = "memory-snapshot";
const boundary = "opening-context";

pub const Authority = struct {
    context: ?*const anyopaque,
    check: *const fn (?*const anyopaque, Io, Request) Error!bool,

    pub const Action = enum { read, publish };
    pub const Request = struct {
        run_id: []const u8,
        identity: snapshot.Identity,
        action: Action,
    };
};

pub const Recorder = struct {
    /// Dedicated owner-private directory. Cooperating recorders open the
    /// same directory and use the same scoped state service.
    coordination: Io.Dir,
    store: engine.Store,
    authority: Authority,
    digest: crypto.Digest,
    run_id: []const u8,
    layers: []const []const u8,
    max_bytes: usize = 4 * 1024 * 1024,

    pub fn service(recorder: *Recorder) memo.Recorder {
        return .{ .context = recorder, .record = record };
    }

    fn record(context: ?*anyopaque, allocator: Allocator, io: Io, identity: snapshot.Identity, producer: memo.Producer) Error!snapshot.Snapshot {
        const recorder: *const Recorder = @ptrCast(@alignCast(context orelse return error.Store));
        try memory.requireId(recorder.run_id);
        try memory.requireId(identity.lineage_id);
        try recorder.require(io, identity, .read);
        const key = try boundaryKey(allocator, recorder.digest, recorder.run_id, recorder.layers, identity);
        const text = key.text();
        const lock = recorder.coordination.createFile(io, &(text ++ ".record-lock".*), .{
            .truncate = false,
            .lock = .exclusive,
            .permissions = .fromMode(0o600),
        }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.Store,
        };
        defer lock.close(io);
        try recorder.require(io, identity, .read);

        if (recorder.store.load(allocator, io, &text) catch |err| return mapStoreError(err)) |loaded| {
            var prior = loaded;
            defer prior.deinit(allocator);
            if (prior.revision != 1 or prior.bytes.len > recorder.max_bytes) return error.Store;
            var restored = try decode(allocator, prior.bytes);
            errdefer restored.deinit();
            try recorder.require(io, identity, .read);
            return restored;
        }

        try recorder.require(io, identity, .publish);
        var live = try producer.run(producer.context, allocator, io);
        errdefer live.deinit();
        const bytes = try std.json.Stringify.valueAlloc(allocator, .{ .rows = live.value }, .{});
        defer allocator.free(bytes);
        if (bytes.len > recorder.max_bytes) return error.InvalidArgument;
        try recorder.require(io, identity, .publish);
        const revision = recorder.store.commit(allocator, io, &text, null, bytes) catch |err| return mapStoreError(err);
        if (revision != 1) return error.Store;
        try recorder.require(io, identity, .read);
        return live;
    }

    fn require(recorder: *const Recorder, io: Io, identity: snapshot.Identity, action: Authority.Action) Error!void {
        try io.checkCancel();
        if (!try recorder.authority.check(recorder.authority.context, io, .{ .run_id = recorder.run_id, .identity = identity, .action = action }))
            return error.InvalidNamespace;
    }
};

pub fn boundaryKey(allocator: Allocator, digester: crypto.Digest, run_id: []const u8, layers: []const []const u8, identity: snapshot.Identity) Error!keys.StoredKey {
    if (identity.iteration > memory.max_safe_integer) return error.InvalidArgument;
    var memory_scope: std.heap.ArenaAllocator = .init(allocator);
    defer memory_scope.deinit();
    const scratch = memory_scope.allocator();
    const sorted = dispatch.normalizeSet(scratch, layers) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.CanonicalizationFailed => return error.InvalidArgument,
    };
    const body = try wire.object(scratch, &.{
        .{ .name = "_tag", .value = wire.str("HarnessBoundary") },
        .{ .name = "name", .value = wire.str(name) },
        .{ .name = "frame", .value = .{ .integer = @intCast(identity.iteration) } },
        .{ .name = "boundary", .value = wire.str(boundary) },
        .{ .name = "session", .value = wire.str(identity.lineage_id) },
        .{ .name = "run", .value = wire.str(run_id) },
    });
    const empty: std.json.Value = .{ .object = .empty };
    const capabilities = try wire.object(scratch, &.{.{ .name = "declared", .value = try wire.strings(scratch, &.{}) }});
    const material = try wire.object(scratch, &.{
        .{ .name = "kind", .value = wire.str("content") },
        .{ .name = "body", .value = body },
        .{ .name = "inputs", .value = empty },
        .{ .name = "layers", .value = try wire.strings(scratch, sorted) },
        .{ .name = "capabilities", .value = capabilities },
    });
    return keys.deriveKey(allocator, digester, material) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.CanonicalizationFailed => error.InvalidArgument,
        else => error.Store,
    };
}

fn decode(allocator: Allocator, bytes: []const u8) Error!snapshot.Snapshot {
    const Wire = struct { rows: []const snapshot.Row };
    const arena = try memory.newArena(allocator);
    errdefer memory.release(arena);
    const decoded = std.json.parseFromSliceLeaky(Wire, arena.allocator(), bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Store,
    };
    return .{ .arena = arena, .value = decoded.rows };
}

fn mapStoreError(err: engine.StoreError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Store,
    };
}

test "opening memory recording survives a reopened native store without rerunning retrieval" {
    if (@import("builtin").os.tag != .linux and @import("builtin").os.tag != .macos) return error.SkipZigTest;
    const Fixture = struct {
        fail: bool = true,
        calls: usize = 0,
        text: []const u8 = "before restart",

        fn admit(_: ?*const anyopaque, _: Io, request: Authority.Request) Error!bool {
            return std.mem.eql(u8, request.run_id, "synthetic-run") and
                std.mem.eql(u8, request.identity.lineage_id, "synthetic-lineage");
        }

        fn load(context: ?*anyopaque, allocator: Allocator, _: Io) Error!snapshot.Snapshot {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.calls += 1;
            if (fixture.fail) return error.TimeoutError;
            return snapshot.clone(allocator, &.{.{ .origin = .recall, .bank = "authorized", .key = "read", .text = fixture.text }});
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var fixture: Fixture = .{};
    const producer: memo.Producer = .{ .context = &fixture, .run = Fixture.load };
    const identity: snapshot.Identity = .{ .lineage_id = "synthetic-lineage", .iteration = 2 };
    const layers: []const []const u8 = &.{ "z", "e\u{0301}", "a", "é" };
    const key = try boundaryKey(allocator, .standard, "synthetic-run", layers, identity);
    try std.testing.expectEqualStrings("key1_e369d9da07af19ba14d81b488dfa7f1f2535a89ffa1f0a27fc77fccdfe407476", &key.text());
    {
        const store: engine.FileStore = .{ .directory = tmp.dir, .digest = .standard };
        var recorder: Recorder = .{
            .coordination = tmp.dir,
            .store = store.service(),
            .authority = .{ .context = null, .check = Fixture.admit },
            .digest = .standard,
            .run_id = "synthetic-run",
            .layers = layers,
        };
        const service = recorder.service();
        try std.testing.expectError(error.InvalidNamespace, service.record(service.context, allocator, io, .{ .lineage_id = "foreign", .iteration = 2 }, producer));
        try std.testing.expectEqual(@as(usize, 0), fixture.calls);
        try std.testing.expectError(error.TimeoutError, service.record(service.context, allocator, io, identity, producer));
        try std.testing.expectEqual(null, try store.service().load(allocator, io, &key.text()));
        fixture.fail = false;
        var first = try service.record(service.context, allocator, io, identity, producer);
        defer first.deinit();
        try std.testing.expectEqualStrings("before restart", first.value[0].text);
    }
    const reopened = try tmp.dir.openDir(io, ".", .{ .iterate = true });
    defer reopened.close(io);
    const next_store: engine.FileStore = .{ .directory = reopened, .digest = .standard };
    var recorder: Recorder = .{
        .coordination = reopened,
        .store = next_store.service(),
        .authority = .{ .context = null, .check = Fixture.admit },
        .digest = .standard,
        .run_id = "synthetic-run",
        .layers = &.{ "a", "é", "z" },
    };
    fixture.text = "live memory now changed";
    const next = recorder.service();
    var read = try next.record(next.context, allocator, io, identity, producer);
    defer read.deinit();
    try std.testing.expectEqualStrings("before restart", read.value[0].text);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
}
