//! Bazel-style HTTP CAS over an injected, bounded transport.
const std = @import("std");
const contract = @import("store.zig");

const Allocator = std.mem.Allocator;
const Error = contract.ArtifactStoreError;
const Runtime = contract.Runtime;
const Digest = contract.Digest;

const max_batch = 1_000;
const max_batch_body = 256 * 1024;

pub const Header = struct { name: []const u8, value: []const u8 };

pub const Request = struct {
    method: enum { get, head, put, post },
    url: []const u8,
    headers: []const Header,
    body: []const u8 = &.{},
    max_response_bytes: usize = 0,
    timeout: std.Io.Timeout,
};

pub const Response = struct {
    status: u16,
    body: ?[]u8 = null,
    content_length: ?u64 = null,
    range: ?[]u8 = null,

    pub fn deinit(response: Response, allocator: Allocator) void {
        if (response.body) |body| allocator.free(body);
        if (response.range) |range| allocator.free(range);
    }

    fn ok(response: Response) bool {
        return response.status >= 200 and response.status < 300;
    }
};

pub const Transport = struct {
    context: *anyopaque,
    /// Single exchange. Respect the timeout and response limit while reading,
    /// preserve caller cancellation, and return redirect statuses without following them.
    exchange: *const fn (*anyopaque, std.Io, Allocator, Request) Error!Response,
};

pub const Options = struct {
    endpoint: []const u8,
    headers: []const Header = &.{},
    download_timeout_ms: i64 = 60_000,
    upload_timeout_ms: i64 = 60_000,
    request_timeout_ms: i64 = 60_000,
    max_download_bytes: usize = 256 * 1024 * 1024,
    max_find_missing_response_bytes: usize = max_batch_body,
    chunk_bytes: ?usize = null,
    download_policy: contract.DownloadPolicy = .all,
};

pub const RemoteStore = struct {
    arena: std.heap.ArenaAllocator,
    options: Options,
    transport: Transport,

    pub fn init(allocator: Allocator, transport: Transport, options: Options) Error!RemoteStore {
        if (!validEndpoint(options.endpoint) or options.download_timeout_ms <= 0 or options.upload_timeout_ms <= 0 or
            options.request_timeout_ms <= 0 or options.max_download_bytes == 0 or
            options.max_find_missing_response_bytes == 0 or options.max_find_missing_response_bytes > max_batch_body or
            options.chunk_bytes == 0) return error.InvalidConfiguration;
        var owned = std.heap.ArenaAllocator.init(allocator);
        errdefer owned.deinit();
        const arena = owned.allocator();
        var captured = options;
        captured.endpoint = try arena.dupe(u8, std.mem.trimEnd(u8, options.endpoint, "/"));
        const headers = try arena.alloc(Header, options.headers.len);
        var count: usize = 0;
        errdefer for (headers[0..count]) |header| std.crypto.secureZero(u8, @constCast(header.value));
        for (options.headers) |header| {
            if (!validHeader(header)) return error.InvalidConfiguration;
            if (ownedHeader(header.name)) continue;
            headers[count] = .{ .name = try arena.dupe(u8, header.name), .value = try arena.dupe(u8, header.value) };
            count += 1;
        }
        captured.headers = headers[0..count];
        return .{ .arena = owned, .options = captured, .transport = transport };
    }

    pub fn deinit(remote: *RemoteStore) void {
        // These were allocated as writable snapshots. Erase owned header values before release.
        for (remote.options.headers) |header| std.crypto.secureZero(u8, @constCast(header.value));
        remote.arena.deinit();
    }

    pub fn store(remote: *RemoteStore) contract.Store {
        return .{
            .context = remote,
            .download_policy = remote.options.download_policy,
            .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing },
        };
    }

    fn send(
        remote: RemoteStore,
        runtime: Runtime,
        allocator: Allocator,
        request: Request,
        content_type: ?[]const u8,
        range: ?[]const u8,
    ) Error!Response {
        var outgoing = request;
        var headers: std.ArrayList(Header) = .empty;
        defer headers.deinit(allocator);
        try headers.appendSlice(allocator, remote.options.headers);
        if (content_type) |type_name| try headers.append(allocator, .{ .name = "content-type", .value = type_name });
        if (range) |value| try headers.append(allocator, .{ .name = "content-range", .value = value });
        outgoing.headers = headers.items;
        const response = try remote.transport.exchange(remote.transport.context, runtime.io, allocator, outgoing);
        errdefer response.deinit(allocator);
        if (response.body) |body| {
            if (body.len > outgoing.max_response_bytes) return error.TransportFailed;
        }
        return response;
    }

    fn put(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest, bytes: []const u8) Error!void {
        const remote: *RemoteStore = @ptrCast(@alignCast(ctx));
        const bounded = runtime.bounded(remote.options.upload_timeout_ms);
        const target = try remote.url(allocator, &address.text());
        defer allocator.free(target);
        if (remote.options.chunk_bytes) |chunk| {
            if (bytes.len > chunk and try remote.putChunks(bounded, allocator, target, bytes, chunk)) return;
        }
        const response = try remote.send(bounded, allocator, .{
            .method = .put,
            .url = target,
            .headers = &.{},
            .body = bytes,
            .timeout = bounded.timeout,
        }, "application/octet-stream", null);
        defer response.deinit(allocator);
        if (!response.ok()) return error.TransportFailed;
    }

    fn putChunks(
        remote: RemoteStore,
        runtime: Runtime,
        allocator: Allocator,
        target: []const u8,
        bytes: []const u8,
        chunk: usize,
    ) Error!bool {
        if (try remote.holdsWhole(runtime, allocator, target, bytes.len)) return true;
        var buffer: [96]u8 = undefined;
        const query = std.fmt.bufPrint(&buffer, "bytes */{d}", .{bytes.len}) catch return error.InvalidConfiguration;
        const probe = try remote.ranged(runtime, allocator, target, query, &.{});
        defer probe.deinit(allocator);
        if (probe.ok() or rejectsRanges(probe.status)) return false;
        if (probe.status != 308 and probe.status != 404) return error.TransportFailed;
        var offset = if (probe.status == 308) resumeOffset(probe) else 0;
        while (offset < bytes.len) {
            const end = @min(offset +| chunk, bytes.len);
            const range = std.fmt.bufPrint(&buffer, "bytes {d}-{d}/{d}", .{ offset, end - 1, bytes.len }) catch {
                return error.InvalidConfiguration;
            };
            const reply = try remote.ranged(runtime, allocator, target, range, bytes[offset..end]);
            defer reply.deinit(allocator);
            if (reply.status == 308) {
                offset = @max(end, resumeOffset(reply));
                continue;
            }
            if (end == bytes.len and reply.ok()) break;
            if (reply.ok() or rejectsRanges(reply.status)) return false;
            return error.TransportFailed;
        }
        return remote.holdsWhole(runtime, allocator, target, bytes.len);
    }

    fn ranged(
        remote: RemoteStore,
        runtime: Runtime,
        allocator: Allocator,
        target: []const u8,
        range: []const u8,
        bytes: []const u8,
    ) Error!Response {
        return remote.send(runtime, allocator, .{
            .method = .put,
            .url = target,
            .headers = &.{},
            .body = bytes,
            .timeout = runtime.timeout,
        }, "application/octet-stream", range);
    }

    fn holdsWhole(
        remote: RemoteStore,
        runtime: Runtime,
        allocator: Allocator,
        target: []const u8,
        total: usize,
    ) Error!bool {
        const answer = try remote.send(runtime, allocator, .{
            .method = .head,
            .url = target,
            .headers = &.{},
            .timeout = runtime.timeout,
        }, null, null);
        defer answer.deinit(allocator);
        return answer.ok() and answer.content_length == total;
    }

    fn get(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest) Error!contract.Read {
        const remote: *RemoteStore = @ptrCast(@alignCast(ctx));
        const bounded = runtime.bounded(remote.options.download_timeout_ms);
        const target = try remote.url(allocator, &address.text());
        defer allocator.free(target);
        var response = try remote.send(bounded, allocator, .{
            .method = .get,
            .url = target,
            .headers = &.{},
            .timeout = bounded.timeout,
            .max_response_bytes = remote.options.max_download_bytes,
        }, null, null);
        defer response.deinit(allocator);
        if (response.status == 404) return .{ .missing = .{ .digest = address } };
        if (!response.ok()) return error.TransportFailed;
        if (response.content_length) |length| {
            if (length > remote.options.max_download_bytes) return error.TransportFailed;
        }
        const bytes = response.body orelse try allocator.alloc(u8, 0);
        response.body = null;
        return .{ .found = bytes };
    }

    fn has(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest) Error!bool {
        const remote: *RemoteStore = @ptrCast(@alignCast(ctx));
        const target = try remote.url(allocator, &address.text());
        defer allocator.free(target);
        const bounded = runtime.bounded(remote.options.request_timeout_ms);
        const answer = try remote.send(bounded, allocator, .{
            .method = .head,
            .url = target,
            .headers = &.{},
            .timeout = bounded.timeout,
        }, null, null);
        defer answer.deinit(allocator);
        if (answer.status == 404) return false;
        if (!answer.ok()) return error.TransportFailed;
        return true;
    }

    fn findMissing(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, addresses: []const Digest) Error![]Digest {
        const remote: *RemoteStore = @ptrCast(@alignCast(ctx));
        var output: std.ArrayList(Digest) = .empty;
        defer output.deinit(allocator);
        var offset: usize = 0;
        while (offset < addresses.len) {
            const end = @min(offset +| max_batch, addresses.len);
            try remote.batch(runtime, allocator, addresses[offset..end], &output);
            offset = end;
        }
        return output.toOwnedSlice(allocator);
    }

    fn batch(
        remote: RemoteStore,
        runtime: Runtime,
        allocator: Allocator,
        addresses: []const Digest,
        output: *std.ArrayList(Digest),
    ) Error!void {
        const bounded = runtime.bounded(remote.options.request_timeout_ms);
        const url_path = try remote.url(allocator, "findMissing");
        defer allocator.free(url_path);
        const payload = try batchJson(allocator, addresses);
        defer allocator.free(payload);
        const response = try remote.send(bounded, allocator, .{
            .method = .post,
            .url = url_path,
            .headers = &.{},
            .body = payload,
            .timeout = bounded.timeout,
            .max_response_bytes = remote.options.max_find_missing_response_bytes,
        }, "application/json", null);
        defer response.deinit(allocator);
        if (!response.ok()) return error.TransportFailed;
        const body = response.body orelse return error.TransportFailed;
        const Shape = struct { missing: []const []const u8 };
        const parsed = std.json.parseFromSlice(Shape, allocator, body, .{ .ignore_unknown_fields = true }) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.TransportFailed,
            };
        };
        defer parsed.deinit();
        var returned: std.AutoHashMapUnmanaged(Digest, void) = .empty;
        defer returned.deinit(allocator);
        for (parsed.value.missing) |value| {
            const digest = Digest.parse(value) catch continue;
            try returned.put(allocator, digest, {});
        }
        for (addresses) |address| if (returned.contains(address)) try output.append(allocator, address);
    }

    fn url(remote: RemoteStore, allocator: Allocator, segment: []const u8) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/cas/{s}", .{ remote.options.endpoint, segment });
    }
};

fn validEndpoint(endpoint: []const u8) bool {
    for (endpoint) |c| if (c <= 0x20 or c == 0x7f or c == '\\') return false;
    const parsed = std.Uri.parse(endpoint) catch return false;
    if (parsed.user != null or parsed.password != null or parsed.query != null or parsed.fragment != null) return false;
    const component = parsed.host orelse return false;
    if (component.isEmpty()) return false;
    if (std.ascii.eqlIgnoreCase(parsed.scheme, "https")) return true;
    if (!std.ascii.eqlIgnoreCase(parsed.scheme, "http")) return false;
    const host = switch (component) {
        .raw, .percent_encoded => |text| text,
    };
    return std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "127.0.0.1") or
        std.mem.eql(u8, host, "[::1]");
}

fn validHeader(header: Header) bool {
    if (header.name.len == 0 or header.value.len > 16 * 1024) return false;
    for (header.name) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    for (header.value) |c| if (c < 0x20 or c == 0x7f) return false;
    return true;
}

fn ownedHeader(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "content-type") or std.ascii.eqlIgnoreCase(name, "content-range") or
        std.ascii.eqlIgnoreCase(name, "content-length");
}

fn rejectsRanges(status: u16) bool {
    return status == 400 or status == 411 or status == 416;
}

fn resumeOffset(response: Response) usize {
    const value = std.mem.trim(u8, response.range orelse return 0, " \r\n\t");
    const prefix = "bytes=0-";
    if (!std.mem.startsWith(u8, value, prefix)) return 0;
    const digits = value[prefix.len..];
    for (digits) |c| if (!std.ascii.isDigit(c)) return 0;
    const end = std.fmt.parseInt(usize, digits, 10) catch return 0;
    if (end > (1 << 53) - 1) return 0;
    return end +| 1;
}

fn batchJson(allocator: Allocator, addresses: []const Digest) Error![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeAll("{\"digests\":[") catch return error.OutOfMemory;
    for (addresses, 0..) |address, i| {
        if (i > 0) output.writer.writeByte(',') catch return error.OutOfMemory;
        output.writer.print("\"{s}\"", .{&address.text()}) catch return error.OutOfMemory;
    }
    output.writer.writeAll("]}") catch return error.OutOfMemory;
    if (output.written().len > max_batch_body) return error.InvalidConfiguration;
    return output.toOwnedSlice();
}
