//! Shared HTTP cache protocol with injected transport and clock.
const std = @import("std");
const model = @import("model.zig");

const RemoteCacheStore = @This();
const Allocator = std.mem.Allocator;
const Error = model.CacheStoreError;

pub const Options = struct {
    endpoint: []const u8,
    headers: []const std.http.Header = &.{},
    request_timeout_ms: u64 = 60_000,
    max_response_bytes: usize = model.maximum_json_bytes,
};

pub const Request = struct {
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    body: ?[]const u8,
    deadline: std.Io.Timeout,
    max_response_bytes: usize,
};

pub const Response = struct { status: u16, body: []const u8 = &.{} };

/// Requests borrow an operation arena. Transport allocates response bytes in
/// that arena and enforces the shared deadline, size cap and no-redirect policy.
pub const HttpClient = struct {
    context: ?*const anyopaque,
    send_fn: *const fn (?*const anyopaque, Allocator, std.Io, Request) Error!Response,
};

arena: std.heap.ArenaAllocator,
options: Options,
client: HttpClient,
clock: model.Clock,

const vtable: model.CacheStore.VTable = .{ .get = get, .put = put, .evict = evict, .sweep_expired = sweep };

pub fn init(allocator: Allocator, options: Options, client: HttpClient, clock: model.Clock) Error!RemoteCacheStore {
    try validateEndpoint(options.endpoint);
    try model.validateBound(options.request_timeout_ms);
    if (options.request_timeout_ms == 0 or options.max_response_bytes == 0 or
        options.max_response_bytes > model.maximum_json_bytes) return error.InvalidCache;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var snapshot = options;
    snapshot.endpoint = try scratch.dupe(u8, std.mem.trimEnd(u8, options.endpoint, "/"));
    const headers = try scratch.alloc(std.http.Header, options.headers.len);
    for (options.headers, headers) |header, *copy| {
        try validateHeader(header);
        copy.* = .{ .name = try scratch.dupe(u8, header.name), .value = try scratch.dupe(u8, header.value) };
    }
    snapshot.headers = headers;
    return .{ .arena = arena, .options = snapshot, .client = client, .clock = clock };
}

pub fn deinit(remote: *RemoteCacheStore) void {
    remote.arena.deinit();
    remote.* = undefined;
}

pub fn service(remote: *const RemoteCacheStore) model.CacheStore {
    return .{ .context = remote, .vtable = &vtable };
}

fn validateEndpoint(endpoint: []const u8) Error!void {
    if (endpoint.len > 16 * 1024 or !safeText(endpoint) or
        endpoint.len != std.mem.trim(u8, endpoint, " \t").len or std.mem.indexOfScalar(u8, endpoint, '\\') != null)
    {
        return error.InvalidCache;
    }
    const uri = std.Uri.parse(endpoint) catch return error.InvalidCache;
    const component = uri.host orelse return error.InvalidCache;
    const host = switch (component) {
        .raw, .percent_encoded => |s| s,
    };
    if (host.len == 0 or uri.user != null or uri.password != null or uri.query != null or uri.fragment != null) {
        return error.InvalidCache;
    }
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) return;
    const loopback = std.ascii.eqlIgnoreCase(host, "localhost") or std.ascii.endsWithIgnoreCase(host, ".localhost") or
        std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "[::1]");
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "http") or !loopback) return error.InvalidCache;
}

fn validateHeader(header: std.http.Header) Error!void {
    if (header.name.len == 0 or header.value.len > 16 * 1024 or !safeText(header.value)) return error.InvalidCache;
    for (header.name) |char| {
        if (!std.ascii.isAlphanumeric(char) and std.mem.indexOfScalar(u8, "!#$%&'*+.^_`|~-", char) == null) {
            return error.InvalidCache;
        }
    }
}

fn safeText(text: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(text)) return false;
    for (text) |char| if (char < 0x20 or char == 0x7f) return false;
    return true;
}

fn deadline(store: *const RemoteCacheStore, io: std.Io) std.Io.Timeout {
    const span: std.Io.Timeout = .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(@intCast(store.options.request_timeout_ms)) },
    };
    return span.toDeadline(io);
}

fn requestUrl(store: *const RemoteCacheStore, allocator: Allocator, key: []const u8, by: ?model.RecordedBy) Error![]u8 {
    if (by) |fence| {
        var buffer: std.Io.Writer.Allocating = .init(allocator);
        defer buffer.deinit();
        const writer = &buffer.writer;
        writer.print("{s}/ac/{s}?recordedRunId=", .{ store.options.endpoint, key }) catch return error.OutOfMemory;
        encodeQuery(writer, fence.run_id) catch return error.OutOfMemory;
        writer.print("&recordedEventSeq={d}", .{fence.event_seq}) catch return error.OutOfMemory;
        return buffer.toOwnedSlice();
    }
    return std.fmt.allocPrint(allocator, "{s}/ac/{s}", .{ store.options.endpoint, key });
}

fn encodeQuery(writer: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    const hex = "0123456789ABCDEF";
    for (text) |char| switch (char) {
        'a'...'z', 'A'...'Z', '0'...'9', '*', '-', '.', '_' => try writer.writeByte(char),
        ' ' => try writer.writeByte('+'),
        else => try writer.writeAll(&.{ '%', hex[char >> 4], hex[char & 15] }),
    };
}

fn get(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.GetOptions) Error!?model.OwnedEntry {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    const timeout = store.deadline(io);
    try model.validateKey(key);
    try model.validateRecordedBy(options.recorded_by);
    try model.validateAge(options.max_age_ms);
    const floor = if (options.max_age_ms) |age| store.clock.floor(io, age) else null;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const response = try store.client.send_fn(store.client.context, scratch, io, .{
        .method = .GET,
        .url = try store.requestUrl(scratch, key, options.recorded_by),
        .headers = store.options.headers,
        .body = null,
        .deadline = timeout,
        .max_response_bytes = store.options.max_response_bytes,
    });
    if (response.status == 404) return null;
    if (!ok(response.status) or response.body.len > store.options.max_response_bytes) return error.PersistenceFailed;
    const record = try decodeRecord(scratch, response.body);
    if (!std.mem.eql(u8, record.key_digest, key)) return error.DecodeFailed;
    if (floor) |time| if (record.created_at_ms < time) return null;
    return try record.owned(allocator);
}

const WireEntry = struct {
    keyDigest: []const u8,
    result: std.json.Value,
    meta: std.json.Value,
    createdAtMs: u64,
    recordedRunId: []const u8,
    recordedEventSeq: u64,
};

fn decodeRecord(arena: Allocator, body: []const u8) Error!model.Record {
    const json = if (std.mem.startsWith(u8, body, "\xef\xbb\xbf")) body[3..] else body;
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.PersistenceFailed,
    };
    const wire = std.json.parseFromValueLeaky(WireEntry, arena, value, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    const record = model.Record.prepare(arena, .{
        .key_digest = wire.keyDigest,
        .result = wire.result,
        .meta = wire.meta,
        .created_at_ms = wire.createdAtMs,
        .recorded_by = .{ .run_id = wire.recordedRunId, .event_seq = wire.recordedEventSeq },
    }) catch |err| return if (err == error.OutOfMemory) err else error.DecodeFailed;
    _ = encodeRecord(arena, record) catch |err| return if (err == error.OutOfMemory) err else error.DecodeFailed;
    return record;
}

fn encodeRecord(allocator: Allocator, record: model.Record) Error![]u8 {
    var buffer: std.Io.Writer.Allocating = .init(allocator);
    defer buffer.deinit();
    encodeBody(&buffer.writer, record) catch return error.OutOfMemory;
    if (buffer.written().len > model.maximum_json_bytes) return error.InvalidCache;
    return buffer.toOwnedSlice();
}

fn encodeBody(writer: *std.Io.Writer, record: model.Record) std.Io.Writer.Error!void {
    try writer.print("{{\"createdAtMs\":{d},\"keyDigest\":", .{record.created_at_ms});
    try std.json.Stringify.encodeJsonString(record.key_digest, .{}, writer);
    try writer.print(",\"meta\":{s},\"recordedEventSeq\":{d},\"recordedRunId\":", .{
        record.meta_json,
        record.recorded_by.event_seq,
    });
    try std.json.Stringify.encodeJsonString(record.recorded_by.run_id, .{}, writer);
    try writer.print(",\"result\":{s}}}", .{record.result_json});
}

fn put(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    const timeout = store.deadline(io);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const record = try model.Record.prepare(scratch, entry);
    const response = try store.client.send_fn(store.client.context, scratch, io, .{
        .method = .PUT,
        .url = try store.requestUrl(scratch, record.key_digest, null),
        .headers = store.options.headers,
        .body = try encodeRecord(scratch, record),
        .deadline = timeout,
        .max_response_bytes = store.options.max_response_bytes,
    });
    if (response.status == 409) return .conflict;
    if (!ok(response.status)) return error.PersistenceFailed;
    return if (response.status == 201) .inserted else .existing_same;
}

fn evict(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.EvictOptions) Error!bool {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    const timeout = store.deadline(io);
    try model.validateKey(key);
    try model.validateRecordedBy(options.if_recorded_by);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const response = try store.client.send_fn(store.client.context, scratch, io, .{
        .method = .DELETE,
        .url = try store.requestUrl(scratch, key, options.if_recorded_by),
        .headers = store.options.headers,
        .body = null,
        .deadline = timeout,
        .max_response_bytes = store.options.max_response_bytes,
    });
    if (response.status == 404) return false;
    if (!ok(response.status)) return error.PersistenceFailed;
    return true;
}

fn sweep(_: *const anyopaque, _: Allocator, _: std.Io, age: u64, _: model.SweepOptions) Error!usize {
    try model.validateBound(age);
    return 0;
}

fn ok(status: u16) bool {
    return status >= 200 and status < 300;
}
