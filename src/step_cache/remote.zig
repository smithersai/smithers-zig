//! Shared HTTP cache protocol with injected transport and clock.
const std = @import("std");
const endpoints = @import("endpoint.zig");
const encoding = @import("../bounded_json/encoding.zig");
const failures = @import("failure.zig");
const js_case = @import("../canonical/js_case.zig");
const model = @import("model.zig");

const RemoteCacheStore = @This();
const Allocator = std.mem.Allocator;
const Error = model.CacheStoreError;
const Failure = failures.Failure;
const Reporter = failures.Reporter;

pub const default_request_timeout_ms: u64 = 60_000;
pub const maximum_entry_bytes = model.maximum_json_bytes;
const maximum_text_units = 16 * 1024;

pub const Options = struct {
    /// The cache root. It is normalized as a URL, without trailing slashes.
    endpoint: []const u8,
    /// Sent with every request under a lowercase name. A later header replaces
    /// an earlier one of the same name.
    headers: []const std.http.Header = &.{},
    request_timeout_ms: u64 = default_request_timeout_ms,
    max_response_bytes: usize = maximum_entry_bytes,
    /// Receives this tier's refusals, which a combined store only counts.
    failures: ?Reporter = null,
};

pub const Request = struct {
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    body: ?[]const u8,
    deadline: std.Io.Timeout,
    max_response_bytes: usize,
    /// Where a transport may explain an error.PersistenceFailed.
    refusal: ?*Refusal = null,
};

/// What stopped a transport. It carries no request text.
pub const Refusal = union(enum) {
    request: ?Failure.Reason,
    body: ?Failure.Reason,
    /// Bytes declared, or read before the bound stopped the transfer.
    oversized: u64,
    deadline,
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
    const reporter = options.failures;
    if (!validText(options.endpoint) or !trimmed(options.endpoint)) {
        return Reporter.refuse(reporter, .{ .configuration = .options });
    }
    for (options.headers) |header| if (!validHeader(header)) return Reporter.refuse(reporter, .{ .configuration = .options });

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var snapshot = options;
    snapshot.endpoint = endpoints.normalize(scratch, options.endpoint) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidEndpoint => Reporter.refuse(reporter, .{ .configuration = .endpoint }),
        error.InvalidProtocol => Reporter.refuse(reporter, .{ .configuration = .protocol }),
        error.InvalidAuthority => Reporter.refuse(reporter, .{ .configuration = .authority }),
    };
    if (options.request_timeout_ms == 0 or options.request_timeout_ms > model.maximum_safe_integer) {
        return Reporter.refuse(reporter, .{ .configuration = .request_timeout });
    }
    if (options.max_response_bytes == 0 or options.max_response_bytes > maximum_entry_bytes) {
        return Reporter.refuse(reporter, .{ .configuration = .max_response_bytes });
    }
    snapshot.headers = try foldHeaders(scratch, options.headers);
    return .{ .arena = arena, .options = snapshot, .client = client, .clock = clock };
}

fn foldHeaders(arena: Allocator, input: []const std.http.Header) Allocator.Error![]const std.http.Header {
    const headers = try arena.alloc(std.http.Header, input.len);
    var count: usize = 0;
    for (input) |header| {
        const name = try std.ascii.allocLowerString(arena, header.name);
        const slot = for (headers[0..count]) |*seen| {
            if (std.mem.eql(u8, seen.name, name)) break seen;
        } else added: {
            count += 1;
            break :added &headers[count - 1];
        };
        slot.* = .{ .name = name, .value = try arena.dupe(u8, header.value) };
    }
    return headers[0..count];
}

pub fn deinit(remote: *RemoteCacheStore) void {
    remote.arena.deinit();
    remote.* = undefined;
}

pub fn service(remote: *const RemoteCacheStore) model.CacheStore {
    return .{ .context = remote, .vtable = &vtable };
}

fn trimmed(text: []const u8) bool {
    const inner = js_case.trim(text) catch return false;
    return inner.len == text.len;
}

fn validHeader(header: std.http.Header) bool {
    if (header.name.len == 0 or !validText(header.value)) return false;
    for (header.name) |char| {
        if (!std.ascii.isAlphanumeric(char) and std.mem.indexOfScalar(u8, "!#$%&'*+.^_`|~-", char) == null) return false;
    }
    return true;
}

fn validText(text: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(text) or encoding.exceedsUtf16(text, maximum_text_units)) return false;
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

const Exchange = struct { method: std.http.Method, url: []const u8, body: ?[]const u8 = null, deadline: std.Io.Timeout };

fn send(store: *const RemoteCacheStore, arena: Allocator, io: std.Io, operation: Failure.Operation, exchange: Exchange) Error!Response {
    var refusal: Refusal = .{ .request = null };
    return store.client.send_fn(store.client.context, arena, io, .{
        .method = exchange.method,
        .url = exchange.url,
        .headers = store.options.headers,
        .body = exchange.body,
        .deadline = exchange.deadline,
        .max_response_bytes = store.options.max_response_bytes,
        .refusal = &refusal,
    }) catch |err| {
        // An injected transport's own code has no pinned message to report.
        if (err != error.PersistenceFailed) return err;
        return store.refuse(switch (refusal) {
            .request => |reason| .{ .transport = .{ .operation = operation, .reason = stable(reason) } },
            .body => |reason| .{ .body = .{ .reason = stable(reason) } },
            .oversized => |received| .{ .oversized = .{ .received = received, .bound = store.options.max_response_bytes } },
            .deadline => .deadline,
        });
    };
}

/// Drops a code that is not a bare identifier. A transport could otherwise
/// place text that names a credential in a public message.
fn stable(reason: ?Failure.Reason) ?Failure.Reason {
    var vetted = reason orelse return null;
    const text = vetted.code orelse return vetted;
    const plain = for (text) |char| {
        if (!std.ascii.isUpper(char) and !std.ascii.isDigit(char) and char != '_') break false;
    } else text.len >= 2 and text.len <= 64 and std.ascii.isUpper(text[0]);
    if (!plain) vetted.code = null;
    return vetted;
}

fn refuse(store: *const RemoteCacheStore, failure: Failure) Error {
    return Reporter.refuse(store.options.failures, failure);
}

fn get(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.GetOptions) Error!?model.OwnedEntry {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    const timeout = store.deadline(io);
    model.validateKey(key) catch return store.refuse(.key_digest);
    model.validateRecordedBy(options.recorded_by) catch return store.refuse(.{ .provenance = .recorded_by });
    model.validateAge(options.max_age_ms) catch return store.refuse(.{ .bound = .max_age_ms });
    const floor = if (options.max_age_ms) |age| store.clock.floor(io, age) else null;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const response = try store.send(scratch, io, .get, .{
        .method = .GET,
        .url = try store.requestUrl(scratch, key, options.recorded_by),
        .deadline = timeout,
    });
    if (response.status == 404) return null;
    if (!ok(response.status)) return store.refuse(.{ .status = .{ .operation = .get, .status = response.status } });
    if (response.body.len > store.options.max_response_bytes) {
        return store.refuse(.{ .oversized = .{ .received = response.body.len, .bound = store.options.max_response_bytes } });
    }
    if (!std.unicode.utf8ValidateSlice(response.body)) {
        return store.refuse(.{ .body = .{ .reason = .{ .code = "ERR_ENCODING_INVALID_ENCODED_DATA" } } });
    }
    const document = model.parseDocument(scratch, std.mem.cutPrefix(u8, response.body, "\xef\xbb\xbf") orelse response.body) catch |err| {
        return if (err == error.OutOfMemory) error.OutOfMemory else store.refuse(.{ .body = .{} });
    };
    const record = admitWire(scratch, document) catch |err| {
        return if (err == error.OutOfMemory) err else store.refuse(.wire_entry);
    };
    if (!std.mem.eql(u8, record.key_digest, key)) {
        return store.refuse(.{ .wire_key = .{ .requested = key, .received = record.key_digest } });
    }
    if (floor) |time| if (record.created_at_ms < time) return null;
    return try record.owned(allocator);
}

/// A lookup answers only an entry that a publication could send again.
fn admitWire(arena: Allocator, document: std.json.Value) Error!model.Record {
    const entry = wireEntry(document) orelse return error.DecodeFailed;
    const record = try model.Record.prepare(arena, entry);
    _ = try model.encodeEntryCanonical(arena, entry);
    return record;
}

/// Reads the six members by their exact JSON types. The generic decoder would
/// also take a digit string for a number and a byte array for text.
fn wireEntry(document: std.json.Value) ?model.CacheEntry {
    const fields = switch (document) {
        .object => |object| object,
        else => return null,
    };
    if (fields.count() != 6) return null;
    return .{
        .key_digest = wireText(fields.get("keyDigest")) orelse return null,
        .result = fields.get("result") orelse return null,
        .meta = fields.get("meta") orelse return null,
        .created_at_ms = wireNatural(fields.get("createdAtMs")) orelse return null,
        .recorded_by = .{
            .run_id = wireText(fields.get("recordedRunId")) orelse return null,
            .event_seq = wireNatural(fields.get("recordedEventSeq")) orelse return null,
        },
    };
}

fn wireText(value: ?std.json.Value) ?[]const u8 {
    return switch (value orelse return null) {
        .string => |text| text,
        else => null,
    };
}

fn wireNatural(value: ?std.json.Value) ?u64 {
    return switch (value orelse return null) {
        .integer => |number| std.math.cast(u64, number),
        .float => |number| if (number >= 0 and number <= model.maximum_safe_integer and @trunc(number) == number) @intFromFloat(number) else null,
        else => null,
    };
}

fn put(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    const timeout = store.deadline(io);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const record = try model.Record.admit(scratch, entry, store.options.failures);
    const response = try store.send(scratch, io, .put, .{
        .method = .PUT,
        .url = try store.requestUrl(scratch, record.key_digest, null),
        .body = try model.encodeEntry(scratch, entry, store.options.failures),
        .deadline = timeout,
    });
    if (response.status == 409) return .conflict;
    if (!ok(response.status)) return store.refuse(.{ .status = .{ .operation = .put, .status = response.status } });
    return if (response.status == 201) .inserted else .existing_same;
}

fn evict(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.EvictOptions) Error!bool {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    const timeout = store.deadline(io);
    model.validateKey(key) catch return store.refuse(.key_digest);
    model.validateRecordedBy(options.if_recorded_by) catch return store.refuse(.{ .provenance = .eviction_fence });
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const response = try store.send(scratch, io, .evict, .{
        .method = .DELETE,
        .url = try store.requestUrl(scratch, key, options.if_recorded_by),
        .deadline = timeout,
    });
    if (response.status == 404) return false;
    if (!ok(response.status)) return store.refuse(.{ .status = .{ .operation = .evict, .status = response.status } });
    return true;
}

fn sweep(context: *const anyopaque, _: Allocator, _: std.Io, age: u64, _: model.SweepOptions) Error!usize {
    const store: *const RemoteCacheStore = @ptrCast(@alignCast(context));
    model.validateBound(age) catch return store.refuse(.{ .bound = .older_than_ms });
    return 0;
}

fn ok(status: u16) bool {
    return status >= 200 and status < 300;
}
