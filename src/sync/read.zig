//! Generation-fenced deterministic reading over injected durable storage.
const std = @import("std");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const sync = @import("../sync.zig");
const protocol = @import("protocol.zig");

pub const Request = struct {
    protocol_version: ?i64 = protocol.version,
    scope: protocol.Scope,
    cursors: []const protocol.RunCursor = &.{},
    limit: usize,
    capability: ?protocol.ShareCapability = null,

    pub fn decode(
        allocator: std.mem.Allocator,
        input: []const u8,
        limits: json.Limits,
    ) json.DecodeError!std.json.Parsed(Request) {
        const document = try json.parse(allocator, input, limits);
        errdefer document.deinit();
        const object = try json.object(document.value);
        const version = if (object.get("protocolVersion")) |raw| try json.integer(raw) else null;
        const cursors = try json.require(object, "cursors");
        if (cursors != .array) return error.InvalidPayload;
        const arena = document.arena.allocator();
        const owned = try arena.alloc(protocol.RunCursor, cursors.array.items.len);
        for (cursors.array.items, owned) |item, *slot| slot.* = try protocol.RunCursor.decode(item);
        const limit = try json.natur(object, "limit");
        if (limit == 0 or limit > protocol.max_read_limit) return error.InvalidPayload;
        return .{ .arena = document.arena, .value = .{
            .protocol_version = version,
            .scope = try protocol.Scope.decode(try json.require(object, "scope")),
            .cursors = owned,
            .limit = @intCast(limit),
            .capability = if (object.get("capability")) |raw| try protocol.ShareCapability.decode(raw) else null,
        } };
    }

    pub fn jsonStringify(request: Request, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        if (request.protocol_version) |version| try protocol.field(stream, "protocolVersion", version);
        try protocol.field(stream, "scope", request.scope);
        try protocol.field(stream, "cursors", request.cursors);
        try protocol.field(stream, "limit", request.limit);
        if (request.capability) |capability| try protocol.field(stream, "capability", capability);
        try stream.endObject();
    }
};

pub const Page = struct {
    entries: []const journal.Entry,
    cursors: []const protocol.ServerCursor,
    done: bool,

    /// Writes an admitted server page with journal payload and meta as JSON values.
    pub fn write(page: Page, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        var stream: std.json.Stringify = .{ .writer = writer };
        try stream.beginObject();
        try stream.objectField("entries");
        try stream.beginArray();
        for (page.entries) |entry| try writeEntry(entry, &stream);
        try stream.endArray();
        try protocol.field(&stream, "cursors", page.cursors);
        try protocol.field(&stream, "done", page.done);
        try stream.endObject();
    }
};

pub const Owned = struct {
    arena: std.heap.ArenaAllocator,
    result: sync.Result(Page),

    pub fn deinit(owned: *Owned) void {
        owned.arena.deinit();
        owned.* = undefined;
    }
};

pub const Catalog = struct {
    context: ?*anyopaque,
    list: *const fn (?*anyopaque, std.mem.Allocator, std.Io) anyerror![]const protocol.RunId,
};

pub const Ledger = struct {
    context: *const anyopaque,
    head: *const fn (*const anyopaque, std.Io, protocol.RunId) journal.JournalError!journal.Head,
    entries: *const fn (
        *const anyopaque,
        std.mem.Allocator,
        std.Io,
        journal.EntriesOptions,
        *journal.ErrorDetail,
    ) journal.JournalError!journal.EntriesPage,

    pub fn fromJournal(source: *const journal.Journal) Ledger {
        return .{ .context = source, .head = journalHead, .entries = journalEntries };
    }

    fn journalHead(ctx: *const anyopaque, io: std.Io, id: protocol.RunId) journal.JournalError!journal.Head {
        const source: *const journal.Journal = @ptrCast(@alignCast(ctx));
        var mounted = source.*;
        mounted.io = io;
        return mounted.head(id);
    }

    fn journalEntries(
        ctx: *const anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        options: journal.EntriesOptions,
        detail: *journal.ErrorDetail,
    ) journal.JournalError!journal.EntriesPage {
        const source: *const journal.Journal = @ptrCast(@alignCast(ctx));
        var mounted = source.*;
        mounted.io = io;
        return mounted.entriesWithDetail(allocator, options, detail);
    }
};

pub const Withheld = struct { run_id: protocol.RunId, seq: protocol.Seq, bytes: usize, max_frame_bytes: usize };
pub const Observer = struct {
    context: ?*anyopaque,
    withheld: *const fn (?*anyopaque, std.Io, Withheld) void,
};

pub const Server = struct {
    ledger: Ledger,
    catalog: Catalog,
    authorization: sync.Authorization,
    clock: sync.Clock,
    max_frame_bytes: usize = protocol.default_max_frame_bytes,
    observer: ?Observer = null,

    pub fn read(server: Server, allocator: std.mem.Allocator, io: std.Io, request: Request) sync.HostError!Owned {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const result = try server.readIn(allocator, arena.allocator(), io, request);
        return .{ .arena = arena, .result = result };
    }

    fn readIn(
        server: Server,
        allocator: std.mem.Allocator,
        arena: std.mem.Allocator,
        io: std.Io,
        request: Request,
    ) sync.HostError!sync.Result(Page) {
        request.scope.validate() catch return .{ .refused = invalid_request };
        if (sync.checkVersion(request.protocol_version)) |refusal| return .{ .refused = refusal };
        if (request.limit == 0 or request.limit > protocol.max_read_limit) return .{ .refused = invalid_request };
        if (request.capability) |capability| capability.validate() catch return .{ .refused = invalid_request };

        var cursors: std.ArrayList(protocol.ServerCursor) = .empty;
        var indices: std.StringHashMapUnmanaged(usize) = .empty;
        for (request.cursors) |cursor| {
            cursor.validate() catch return .{ .refused = invalid_request };
            const id = try arena.dupe(u8, cursor.run_id);
            const row = try indices.getOrPut(arena, id);
            if (row.found_existing) return .{ .refused = .{
                .code = .invalid_request,
                .message = "Cursors name one run more than once",
                .cause = "duplicate_cursor",
            } };
            row.value_ptr.* = cursors.items.len;
            try cursors.append(arena, .{
                .run_id = id,
                .after_seq = cursor.after_seq,
                .generation = cursor.generation orelse 0,
            });
        }

        const grant = try server.authorize(arena, io, request.scope, request.capability);
        var deadline = switch (grant) {
            .error_value => |refusal| return .{ .refused = refusal },
            .grant => |approved| if (approved) |allowed| allowed.expires_at_ms else return .{ .refused = unauthorized },
        };
        const single: [1]protocol.RunId = .{if (request.scope == .run) request.scope.run else ""};
        const ids = if (request.scope == .run)
            &single
        else
            server.catalog.list(server.catalog.context, arena, io) catch |err|
                return portFailure(err, "Run catalog is unavailable");
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var pending: std.ArrayList(Pending) = .empty;
        for (ids) |borrowed| {
            protocol.validateRunId(borrowed) catch return .{ .refused = invalid_record };
            const id = try arena.dupe(u8, borrowed);
            if ((try seen.getOrPut(arena, id)).found_existing) continue;
            const index = indices.get(id);
            try pending.append(arena, .{
                .run_id = id,
                .index = index,
                .initial = if (index) |i| cursors.items[i].after_seq else null,
                .generation = if (index) |i| cursors.items[i].generation else null,
            });
        }
        if (request.scope == .workspace) {
            std.mem.sortUnstable(Pending, pending.items, {}, Pending.byId);
            var count: usize = 0;
            for (pending.items) |run| {
                if (branchOf(run.run_id) != null) {
                    const branch = try server.authorize(arena, io, .{ .run = run.run_id }, request.capability);
                    const allowed = switch (branch) {
                        .grant => |approved| approved orelse continue,
                        .error_value => |refusal| return .{ .refused = refusal },
                    };
                    deadline = earliest(deadline, allowed.expires_at_ms);
                }
                pending.items[count] = run;
                count += 1;
            }
            pending.items.len = count;
        }
        if (try server.expired(io, deadline)) return .{ .refused = credential_expired };

        std.mem.sortUnstable(Pending, pending.items, {}, Pending.lessThan);
        const share = @max(1, request.limit / @max(1, pending.items.len));
        var page: Draft = .{ .cursors = cursors };
        for (pending.items) |*run| {
            if (page.entries.items.len == request.limit) break;
            const cap = @min(share, request.limit - page.entries.items.len);
            const progress = try server.serve(allocator, arena, io, &page, run, cap);
            if (page.stop(run, progress, request.scope)) |refusal| return .{ .refused = refusal };
            if (page.truncated) break;
        }
        for (pending.items) |*run| {
            if (page.truncated or page.entries.items.len == request.limit) break;
            if (!run.more or run.withheld != null) continue;
            const cap = request.limit - page.entries.items.len;
            const progress = try server.serve(allocator, arena, io, &page, run, cap);
            if (page.stop(run, progress, request.scope)) |refusal| return .{ .refused = refusal };
        }
        if (try server.expired(io, deadline)) return .{ .refused = credential_expired };
        var behind = false;
        for (pending.items) |run| {
            if (run.withheld) |withheld| {
                if (server.observer) |observer| observer.withheld(observer.context, io, withheld);
            } else if (run.more) behind = true;
        }
        return .{ .ok = .{
            .entries = page.entries.items,
            .cursors = page.cursors.items,
            .done = !page.truncated and !behind and page.entries.items.len < request.limit,
        } };
    }

    fn authorize(
        server: Server,
        allocator: std.mem.Allocator,
        io: std.Io,
        scope: protocol.Scope,
        capability: ?protocol.ShareCapability,
    ) sync.HostError!union(enum) { grant: ?sync.Authorization.Grant, error_value: protocol.SyncError } {
        const auth = server.authorization;
        return .{ .grant = auth.grant(auth.context, allocator, io, scope, capability) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .error_value = .{ .code = .unknown, .message = "Sync authorization lookup failed" } },
        } };
    }

    fn expired(server: Server, io: std.Io, deadline: ?u64) std.Io.Cancelable!bool {
        return if (deadline) |end| end <= try server.clock.nowMillis(server.clock.context, io) else false;
    }

    fn serve(
        server: Server,
        allocator: std.mem.Allocator,
        arena: std.mem.Allocator,
        io: std.Io,
        page: *Draft,
        run: *Pending,
        cap: usize,
    ) sync.HostError!Step {
        const ledger = server.ledger;
        const before = ledger.head(ledger.context, io, run.run_id) catch |err|
            return .{ .refused = try journalFailure(err, run.run_id, null, .{}) };
        validateHead(before) catch return .{ .refused = invalid_record };
        if (run.generation) |expected| {
            if (expected != before.generation) return .{ .refused = changedLineage(run.run_id, before) };
        }
        const after = if (run.index) |i| page.cursors.items[i].after_seq else null;
        var detail: journal.ErrorDetail = .{};
        var batch = ledger.entries(ledger.context, allocator, io, .{
            .run_id = run.run_id,
            .after = after,
            .limit = cap,
        }, &detail) catch |err| return .{ .refused = try journalFailure(err, run.run_id, before.generation, detail) };
        defer batch.deinit();
        const current = ledger.head(ledger.context, io, run.run_id) catch |err|
            return .{ .refused = try journalFailure(err, run.run_id, before.generation, .{}) };
        validateHead(current) catch return .{ .refused = invalid_record };
        if (current.generation != before.generation) return .{ .refused = changedLineage(run.run_id, current) };
        if (batch.entries.len > cap) return .{ .refused = invalid_record };
        run.generation = before.generation;

        var previous = after;
        for (batch.entries) |entry| {
            if (!std.mem.eql(u8, entry.run_id, run.run_id))
                return .{ .refused = recordViolation("foreign_run") };
            if (previous) |last| if (entry.seq <= last)
                return .{ .refused = recordViolation("non_monotonic_sequence") };
            if (try validateEntry(allocator, entry)) |refusal| return .{ .refused = refusal };
            previous = entry.seq;
        }
        for (batch.entries) |entry| {
            const bytes = entryBytes(entry) catch return .{ .refused = invalid_record };
            if (bytes > server.max_frame_bytes) return .{ .withheld = .{
                .run_id = run.run_id,
                .seq = entry.seq,
                .bytes = bytes,
                .max_frame_bytes = server.max_frame_bytes,
            } };
            if (bytes > server.max_frame_bytes - page.bytes) return .truncated;
            try page.entries.append(arena, try entry.clone(arena));
            page.bytes += bytes;
            if (run.index) |i| {
                page.cursors.items[i].after_seq = entry.seq;
            } else {
                run.index = page.cursors.items.len;
                try page.cursors.append(arena, .{
                    .run_id = run.run_id,
                    .after_seq = entry.seq,
                    .generation = before.generation,
                });
            }
        }
        return if (batch.has_more) .more else .drained;
    }
};

const Pending = struct {
    run_id: protocol.RunId,
    index: ?usize,
    initial: ?protocol.Seq,
    generation: ?u64,
    more: bool = false,
    withheld: ?Withheld = null,

    fn lessThan(_: void, left: Pending, right: Pending) bool {
        if (left.initial != right.initial) {
            const a = left.initial orelse return true;
            const b = right.initial orelse return false;
            return a < b;
        }
        return byId({}, left, right);
    }

    fn byId(_: void, left: Pending, right: Pending) bool {
        return utf16Order(left.run_id, right.run_id) == .lt;
    }
};

const Draft = struct {
    entries: std.ArrayList(journal.Entry) = .empty,
    cursors: std.ArrayList(protocol.ServerCursor),
    bytes: usize = 0,
    truncated: bool = false,

    fn stop(page: *Draft, run: *Pending, progress: Step, scope: protocol.Scope) ?protocol.SyncError {
        switch (progress) {
            .more => run.more = true,
            .drained => {},
            .truncated => page.truncated = true,
            .withheld => |withheld| {
                if (scope == .run) return .{
                    .code = .frame_too_large,
                    .message = "Encoded entry exceeds the frame ceiling",
                };
                run.withheld = withheld;
            },
            .refused => |refusal| return refusal,
        }
        return null;
    }
};

const Step = union(enum) { drained, more, truncated, withheld: Withheld, refused: protocol.SyncError };

const branch_prefix = "flows/branch/";
const branch_command = "flows/branch/command";
const unauthorized: protocol.SyncError = .{
    .code = .unauthorized,
    .message = "Reading this scope requires authorization",
};
const credential_expired: protocol.SyncError = .{
    .code = .unauthorized,
    .message = "The capability authorizing this subscription has expired",
};
const invalid_request: protocol.SyncError = .{ .code = .invalid_request, .message = "Invalid sync read request" };
const invalid_record: protocol.SyncError = .{ .code = .decode_failed, .message = "Invalid sync record" };

fn branchOf(run_id: protocol.RunId) ?[]const u8 {
    if (run_id.len <= branch_prefix.len or !std.mem.startsWith(u8, run_id, branch_prefix)) return null;
    return run_id[branch_prefix.len..];
}

fn earliest(left: ?u64, right: ?u64) ?u64 {
    const a = left orelse return right;
    return if (right) |b| @min(a, b) else a;
}

fn recordViolation(cause: []const u8) protocol.SyncError {
    return .{ .code = .protocol_violation, .message = "Invalid record order or scope", .cause = cause };
}

fn validateHead(head: journal.Head) protocol.ShapeError!void {
    try protocol.validateGeneration(head.generation);
    if (head.after_seq) |seq| try protocol.validateSeq(seq);
}

fn changedLineage(run_id: protocol.RunId, head: journal.Head) protocol.SyncError {
    return .{
        .code = .lineage_changed,
        .message = "Run was rewound; rebuild from the archive boundary",
        .rewind = .{
            .run_id = run_id,
            .generation = head.generation,
            .after_seq = if (head.after_seq) |seq| @intCast(seq) else -1,
        },
    };
}

fn portFailure(err: anyerror, message: []const u8) sync.HostError!sync.Result(Page) {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => .{ .refused = .{ .code = .unknown, .message = message } },
    };
}

fn journalFailure(
    err: journal.JournalError,
    run_id: protocol.RunId,
    generation: ?u64,
    detail: journal.ErrorDetail,
) sync.HostError!protocol.SyncError {
    const code = journal.errorCode(err) orelse return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => .{ .code = .unknown, .message = "Journal read failed" },
    };
    if (code == .compacted) {
        if (detail.checkpoint_seq) |floor| {
            protocol.validateSeq(floor) catch return invalid_record;
            return .{
                .code = .compacted,
                .message = "Run is compacted above the requested cursor",
                .cause = @tagName(code),
                .resync = .{ .run_id = run_id, .checkpoint_seq = floor, .generation = generation },
            };
        }
    }
    return .{
        .code = switch (code) {
            .decode_failed => .decode_failed,
            .journal_closed => .closed,
            .queue_overflow => .backpressure,
            else => .unknown,
        },
        .message = "Journal read failed",
        .cause = @tagName(code),
    };
}

fn validateEntry(allocator: std.mem.Allocator, entry: journal.Entry) std.mem.Allocator.Error!?protocol.SyncError {
    for ([_][]const u8{ entry.run_id, entry.source_id, entry.event_type }) |text| {
        protocol.validateRunId(text) catch return invalid_record;
    }
    if (!std.unicode.utf8ValidateSlice(entry.event_id)) return invalid_record;
    protocol.validateSeq(entry.seq) catch return invalid_record;
    protocol.validateSeq(entry.source_seq) catch return invalid_record;
    protocol.validateGeneration(entry.emitted_at_ms) catch return invalid_record;
    const payload = json.parse(allocator, entry.payload_json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return invalid_record,
    };
    defer payload.deinit();
    const meta = json.parse(allocator, entry.meta_json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return invalid_record,
    };
    defer meta.deinit();
    if (!std.mem.eql(u8, entry.event_type, branch_command)) return null;
    const object = json.object(payload.value) catch return invalid_record;
    for ([_][]const u8{ "commandId", "participantId", "name" }) |key| {
        const value = json.field(object, key) catch return invalid_record;
        if (value.len == 0) return invalid_record;
    }
    for ([_][]const u8{ "args", "target", "capabilityId" }) |key| {
        _ = json.optional(object, key) catch return invalid_record;
    }
    if (json.optional(object, "branchId") catch return invalid_record) |asked| {
        const actual = branchOf(entry.run_id) orelse return recordViolation("foreign_branch");
        if (!std.mem.eql(u8, actual, asked)) return recordViolation("foreign_branch");
    }
    return null;
}

fn entryBytes(entry: journal.Entry) std.Io.Writer.Error!usize {
    var buf: [256]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&buf);
    var stream: std.json.Stringify = .{ .writer = &counter.writer };
    try writeEntry(entry, &stream);
    return std.math.cast(usize, counter.fullCount()) orelse return error.WriteFailed;
}

fn writeEntry(entry: journal.Entry, stream: *std.json.Stringify) std.Io.Writer.Error!void {
    try stream.beginObject();
    try protocol.field(stream, "runId", entry.run_id);
    try protocol.field(stream, "seq", entry.seq);
    try protocol.field(stream, "eventId", entry.event_id);
    try protocol.field(stream, "sourceId", entry.source_id);
    try protocol.field(stream, "sourceSeq", entry.source_seq);
    try protocol.field(stream, "emittedAtMs", entry.emitted_at_ms);
    try protocol.field(stream, "eventType", entry.event_type);
    try stream.objectField("payload");
    try stream.beginWriteRaw();
    try stream.writer.writeAll(entry.payload_json);
    stream.endWriteRaw();
    try stream.objectField("meta");
    try stream.beginWriteRaw();
    try stream.writer.writeAll(entry.meta_json);
    stream.endWriteRaw();
    try stream.endObject();
}

fn utf16Order(left: []const u8, right: []const u8) std.math.Order {
    var lhs = std.unicode.Utf8View.initUnchecked(left).iterator();
    var rhs = std.unicode.Utf8View.initUnchecked(right).iterator();
    while (lhs.nextCodepoint()) |a| {
        const b = rhs.nextCodepoint() orelse return .gt;
        if (a != b) return std.math.order(utf16Rank(a), utf16Rank(b));
    }
    return if (rhs.nextCodepoint() == null) .eq else .lt;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

test "read wire request preserves an omitted legacy generation and a missing version" {
    const allocator = std.testing.allocator;
    const input = "{\"scope\":{\"_tag\":\"Run\",\"runId\":\"fixture\"},\"cursors\":[" ++
        "{\"runId\":\"fixture\",\"afterSeq\":0}],\"limit\":1}";
    const parsed = try Request.decode(allocator, input, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.protocol_version == null);
    try std.testing.expect(parsed.value.cursors[0].generation == null);
    try std.testing.expectEqual(@as(usize, 1), parsed.value.limit);
    const encoded = try std.json.Stringify.valueAlloc(allocator, parsed.value, .{});
    defer allocator.free(encoded);
    try std.testing.expectEqualStrings(input, encoded);
}

test "workspace paging is stable, releases unused shares and limits output by encoded entries" {
    const Fixture = struct {
        fn list(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io) ![]const protocol.RunId {
            return &.{ "run-b", "run-a", "run-b", "flows/branch/private" };
        }

        fn authorize(
            _: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            scope: protocol.Scope,
            _: ?protocol.ShareCapability,
        ) !?sync.Authorization.Grant {
            if (scope == .run and branchOf(scope.run) != null) return null;
            return .{};
        }

        fn now(_: ?*anyopaque, _: std.Io) std.Io.Cancelable!u64 {
            return 0;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const source: journal.Journal = .{
        .io = io,
        .store = memory.store(),
        .redactor = .structural,
        .digest = .standard,
    };
    for ([_][]const u8{ "run-a", "run-a", "run-a", "run-b", "flows/branch/private" }) |run| {
        _ = try source.emitDurableUnfenced(allocator, .{
            .run_id = run,
            .source_id = "fixture",
            .event_type = "test.example",
            .payload = .{ .integer = 42 },
        });
    }
    var server: Server = .{
        .ledger = .fromJournal(&source),
        .catalog = .{ .context = null, .list = Fixture.list },
        .authorization = .{ .context = null, .grant = Fixture.authorize },
        .clock = .{ .context = null, .nowMillis = Fixture.now },
    };
    var first = try server.read(allocator, io, .{ .scope = .workspace, .limit = 1 });
    defer first.deinit();
    try std.testing.expectEqualStrings("run-a", first.result.ok.entries[0].run_id);
    try std.testing.expectEqual(@as(usize, 1), first.result.ok.cursors.len);
    try std.testing.expect(!first.result.ok.done);
    const seed = first.result.ok.cursors[0].asRunCursor();
    var second = try server.read(allocator, io, .{ .scope = .workspace, .limit = 1, .cursors = &.{seed} });
    defer second.deinit();
    try std.testing.expectEqualStrings("run-b", second.result.ok.entries[0].run_id);

    var combined = try server.read(allocator, io, .{ .scope = .workspace, .limit = 4 });
    defer combined.deinit();
    const page = combined.result.ok;
    try std.testing.expectEqual(@as(usize, 4), page.entries.len);
    try std.testing.expectEqualStrings("run-b", page.entries[2].run_id);
    try std.testing.expectEqualStrings("run-a", page.entries[3].run_id);
    try std.testing.expectEqual(@as(u64, 2), page.cursors[0].after_seq);
    try std.testing.expectEqual(@as(u64, 0), page.cursors[0].generation);
    try std.testing.expect(!page.done);

    var json_bytes: std.Io.Writer.Allocating = .init(allocator);
    defer json_bytes.deinit();
    try page.write(&json_bytes.writer);
    const decoded = try json.parse(allocator, json_bytes.written(), .{});
    defer decoded.deinit();
    const entries = decoded.value.object.get("entries").?.array.items;
    try std.testing.expectEqual(@as(i64, 42), entries[0].object.get("payload").?.integer);

    server.max_frame_bytes = try entryBytes(page.entries[0]);
    var limited = try server.read(allocator, io, .{ .scope = .{ .run = "run-a" }, .limit = 3 });
    defer limited.deinit();
    try std.testing.expectEqual(@as(usize, 1), limited.result.ok.entries.len);
    try std.testing.expectEqual(@as(u64, 0), limited.result.ok.cursors[0].after_seq);
    try std.testing.expect(!limited.result.ok.done);
    server.max_frame_bytes -= 1;
    var oversized = try server.read(allocator, io, .{ .scope = .{ .run = "run-a" }, .limit = 3 });
    defer oversized.deinit();
    try std.testing.expectEqual(.frame_too_large, oversized.result.refused.code);
}

test "read fences journal generations around the page and preserves compaction details" {
    const Fixture = struct {
        mode: enum { rewind, compact } = .rewind,
        heads: usize = 0,
        reads: usize = 0,

        fn list(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io) ![]const protocol.RunId {
            return &.{"run"};
        }

        fn authorize(
            _: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            _: protocol.Scope,
            _: ?protocol.ShareCapability,
        ) !?sync.Authorization.Grant {
            return .{};
        }

        fn now(_: ?*anyopaque, _: std.Io) std.Io.Cancelable!u64 {
            return 0;
        }

        fn head(ctx: *const anyopaque, _: std.Io, _: protocol.RunId) journal.JournalError!journal.Head {
            const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
            self.heads += 1;
            if (self.mode == .rewind and self.heads > 1) return .{ .generation = 4, .after_seq = 2 };
            return .{ .generation = 3 };
        }

        fn entries(
            ctx: *const anyopaque,
            allocator: std.mem.Allocator,
            _: std.Io,
            _: journal.EntriesOptions,
            detail: *journal.ErrorDetail,
        ) journal.JournalError!journal.EntriesPage {
            const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
            self.reads += 1;
            if (self.mode == .compact) {
                detail.checkpoint_seq = 8;
                return error.Compacted;
            }
            return .{ .arena = .init(allocator), .entries = &.{}, .has_more = false };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const server: Server = .{
        .ledger = .{ .context = &fixture, .head = Fixture.head, .entries = Fixture.entries },
        .catalog = .{ .context = null, .list = Fixture.list },
        .authorization = .{ .context = null, .grant = Fixture.authorize },
        .clock = .{ .context = null, .nowMillis = Fixture.now },
    };
    var request: Request = .{ .scope = .{ .run = "run" }, .limit = 2 };
    var crossed = try server.read(allocator, io, request);
    defer crossed.deinit();
    try std.testing.expectEqual(.lineage_changed, crossed.result.refused.code);
    try std.testing.expectEqual(@as(u64, 4), crossed.result.refused.rewind.?.generation);
    try std.testing.expectEqual(@as(i64, 2), crossed.result.refused.rewind.?.after_seq);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);

    fixture.mode = .compact;
    request.cursors = &.{.{ .run_id = "run", .after_seq = 1 }};
    var legacy = try server.read(allocator, io, request);
    defer legacy.deinit();
    try std.testing.expectEqual(.lineage_changed, legacy.result.refused.code);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);

    request.cursors = &.{.{ .run_id = "run", .after_seq = 1, .generation = 3 }};
    var compacted = try server.read(allocator, io, request);
    defer compacted.deinit();
    try std.testing.expectEqual(.compacted, compacted.result.refused.code);
    try std.testing.expectEqual(@as(u64, 8), compacted.result.refused.resync.?.checkpoint_seq);
    try std.testing.expectEqual(@as(?u64, 3), compacted.result.refused.resync.?.generation);
    request.cursors = &.{ request.cursors[0], request.cursors[0] };
    var duplicate = try server.read(allocator, io, request);
    defer duplicate.deinit();
    try std.testing.expectEqual(.invalid_request, duplicate.result.refused.code);
    try std.testing.expectEqual(@as(usize, 2), fixture.reads);
}
