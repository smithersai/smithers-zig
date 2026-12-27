//! Records failed HTTP requests by route template, status class and whether they repeat a failed one.
//!
//! Every failure is counted. A run of failures of one request writes a line
//! when it starts, when its status changes and when the request succeeds
//! again. A request is named only by the template its route returns. Its URL is
//! kept as a digest, only to tell a retry from a first failure.
const std = @import("std");
const kernel = @import("../kernel.zig");
const metric = @import("metric.zig");
const record = @import("record.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Key = [Sha256.digest_length]u8;

pub const metric_name = "flows_observability_http_failures";
pub const metric_description = "Failed HTTP requests, by route template, method, status class and whether they repeat a failed one";
pub const default_remember = 256;
const page_url = "http://localhost";

pub const StatusClass = enum { @"4xx", @"5xx", network };

pub const Answer = struct {
    status: u16,
    /// A redirect the caller asked to see instead of follow. It has status 0.
    opaque_redirect: bool = false,
};

/// Null when the answer is not a failure. Status 0 means no answer came.
pub fn statusClass(answer: Answer) ?StatusClass {
    if (answer.opaque_redirect) return null;
    if (answer.status == 0) return .network;
    if (answer.status >= 500) return .@"5xx";
    if (answer.status >= 400) return .@"4xx";
    return null;
}

pub const Route = struct {
    context: ?*anyopaque = null,
    /// The template of a request to record, such as `/api/repos/:owner/:repo`,
    /// or null to leave it alone. The template must hold no id, name or query
    /// value and must outlive the request. An error also leaves it alone.
    template: *const fn (?*anyopaque, std.Uri) anyerror!?[]const u8,
};

pub const Options = struct {
    route: Route,
    /// How many failing requests are remembered. Past it the oldest is
    /// forgotten. Zero keeps one.
    remember: usize = default_remember,
    /// The logger that receives the lines.
    logger: record.LogTarget,
};

/// What the line inherits from the task that sent the request.
pub const Caller = struct {
    annotations: std.json.ObjectMap = .empty,
    span: ?record.SpanIdentity = null,
    fiber_id: u64 = 0,
};

pub const Request = struct {
    method: std.http.Method = .GET,
    url: []const u8,
    caller: Caller = .{},
};

pub const FetchFailures = struct {
    allocator: Allocator,
    io: Io,
    options: Options,
    mutex: Io.Mutex = .init,
    streaks: std.AutoHashMapUnmanaged(Key, *Streak) = .empty,
    /// Every streak, oldest failure first.
    order: std.DoublyLinkedList = .{},
    counts: metric.Labelled(&.{ "route", "method", "statusClass", "retried" }) = .{},

    const Streak = struct {
        node: std.DoublyLinkedList.Node = .{},
        key: Key,
        status: u16,
        failures: u64,
    };

    /// The route and logger must outlive this value. Keep its address stable
    /// while a request is in flight.
    pub fn init(allocator: Allocator, io: Io, options: Options) FetchFailures {
        var admitted = options;
        admitted.remember = @max(1, options.remember);
        return .{ .allocator = allocator, .io = io, .options = admitted };
    }

    /// Call after every request has settled.
    pub fn deinit(failures: *FetchFailures) void {
        while (failures.order.popFirst()) |node| failures.allocator.destroy(owner(node));
        failures.streaks.deinit(failures.allocator);
        failures.counts.deinit(failures.allocator);
        failures.* = undefined;
    }

    /// Names a request before it is sent. Settle the attempt once, before its
    /// result reaches the caller. Recording never fails and never changes it.
    pub fn begin(failures: *FetchFailures, request: Request) Attempt {
        const unobserved: Attempt = .{ .failures = null, .request = request, .route = "", .key = undefined };
        const buffer = failures.allocator.alloc(u8, request.url.len + page_url.len + 1) catch return unobserved;
        defer failures.allocator.free(buffer);
        const url = resolve(buffer, request.url) orelse return unobserved;
        const named = failures.options.route.template(failures.options.route.context, url) catch return unobserved;
        const route = named orelse return unobserved;
        return .{ .failures = failures, .request = request, .route = route, .key = identify(request.method, url) };
    }

    /// One counter point per series for a metric snapshot. The arena owns it.
    pub fn points(failures: *FetchFailures, arena: Allocator) Allocator.Error![]const metric.Point {
        failures.mutex.lockUncancelable(failures.io);
        defer failures.mutex.unlock(failures.io);
        return failures.counts.points(arena, metric_name, metric_description);
    }

    /// Records every request `inner` delivers for one caller. An endpoint that
    /// does not resolve was never sent, so it is not recorded.
    pub fn observe(failures: *FetchFailures, inner: kernel.HttpClient, caller: Caller) ObservedClient {
        return .{ .failures = failures, .inner = inner, .caller = caller };
    }

    fn settle(failures: *FetchFailures, attempt: Attempt, status: u16, failure: ?StatusClass) void {
        const line = failures.advance(attempt, status, failure) orelse return;
        failures.write(attempt, line) catch |err| {
            // The logger consumed the caller's cancellation. Raise it again.
            if (err == error.Canceled) failures.io.recancel();
        };
    }

    const Line = union(enum) {
        recovered: u64,
        failed: struct { status: u16, class: StatusClass, retried: bool, failures: u64 },
    };

    /// Updates the streak and the counter. A failed allocation loses only the
    /// record it was for.
    fn advance(failures: *FetchFailures, attempt: Attempt, status: u16, failure: ?StatusClass) ?Line {
        failures.mutex.lockUncancelable(failures.io);
        defer failures.mutex.unlock(failures.io);
        const known = failures.streaks.get(attempt.key);
        const class = failure orelse {
            const streak = known orelse return null;
            const total = streak.failures;
            failures.forget(streak);
            return .{ .recovered = total };
        };
        const previous: ?u16 = if (known) |streak| streak.status else null;
        const total = if (known) |streak| streak.failures +| 1 else 1;
        if (known) |streak| {
            streak.status = status;
            streak.failures = total;
            failures.order.remove(&streak.node);
            failures.order.append(&streak.node);
        } else {
            failures.remember(.{ .key = attempt.key, .status = status, .failures = total }) catch {};
        }
        const retried = known != null;
        failures.counts.add(failures.allocator, .{
            attempt.route,
            @tagName(attempt.request.method),
            @tagName(class),
            if (retried) "true" else "false",
        }, 1) catch {};
        if (previous == status) return null;
        return .{ .failed = .{ .status = status, .class = class, .retried = retried, .failures = total } };
    }

    fn remember(failures: *FetchFailures, streak: Streak) Allocator.Error!void {
        try failures.streaks.ensureUnusedCapacity(failures.allocator, 1);
        const stored = try failures.allocator.create(Streak);
        stored.* = streak;
        failures.streaks.putAssumeCapacityNoClobber(streak.key, stored);
        failures.order.append(&stored.node);
        if (failures.streaks.count() > failures.options.remember) failures.forget(owner(failures.order.first.?));
    }

    fn forget(failures: *FetchFailures, streak: *Streak) void {
        _ = failures.streaks.remove(streak.key);
        failures.order.remove(&streak.node);
        failures.allocator.destroy(streak);
    }

    fn write(failures: *FetchFailures, attempt: Attempt, line: Line) anyerror!void {
        var scratch: std.heap.ArenaAllocator = .init(failures.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var annotations = try attempt.request.caller.annotations.clone(arena);
        try annotations.put(arena, "route", record.str(attempt.route));
        try annotations.put(arena, "method", record.str(@tagName(attempt.request.method)));
        const total = switch (line) {
            .recovered => |total| total,
            .failed => |failed| total: {
                try annotations.put(arena, "status", .{ .integer = failed.status });
                try annotations.put(arena, "statusClass", record.str(@tagName(failed.class)));
                try annotations.put(arena, "retried", .{ .bool = failed.retried });
                break :total failed.failures;
            },
        };
        try annotations.put(arena, "failures", .{ .integer = @intCast(@min(total, std.math.maxInt(i64))) });
        const logger = failures.options.logger;
        _ = try logger.log(logger.context, .{
            .level = switch (line) {
                .recovered => .info,
                .failed => |failed| if (failed.class == .@"5xx") .err else .warn,
            },
            .message = record.str(if (line == .recovered) "http.request.recovered" else "http.request.failed"),
            .annotations = annotations,
            .span = attempt.request.caller.span,
            .fiber_id = attempt.request.caller.fiber_id,
        });
    }

    fn owner(node: *std.DoublyLinkedList.Node) *Streak {
        return @fieldParentPtr("node", node);
    }
};

/// One request between `begin` and its result. It borrows the request.
pub const Attempt = struct {
    /// Null for a request that is left alone.
    failures: ?*FetchFailures,
    request: Request,
    route: []const u8,
    key: Key,

    pub fn answered(attempt: Attempt, answer: Answer) void {
        const failures = attempt.failures orelse return;
        failures.settle(attempt, answer.status, statusClass(answer));
    }

    /// The request ended without an answer. One its caller canceled did not fail.
    pub fn rejected(attempt: Attempt, err: anyerror) void {
        const failures = attempt.failures orelse return;
        if (err != error.Canceled) failures.settle(attempt, 0, .network);
    }
};

/// Keep its address stable while the service from `client` is in use.
pub const ObservedClient = struct {
    failures: *FetchFailures,
    inner: kernel.HttpClient,
    caller: Caller,

    pub fn client(observed: *ObservedClient) kernel.HttpClient {
        return .{ .context = observed, .resolve = resolveEndpoint, .send = send };
    }

    fn resolveEndpoint(context: ?*anyopaque, allocator: Allocator, io: Io, uri: []const u8) kernel.HostError!kernel.PinnedEndpoint {
        const observed: *const ObservedClient = @ptrCast(@alignCast(context.?));
        return observed.inner.resolve(observed.inner.context, allocator, io, uri);
    }

    fn send(context: ?*anyopaque, allocator: Allocator, io: Io, endpoint: kernel.PinnedEndpoint, input: kernel.HttpRequest) kernel.HostError!kernel.HttpResponse {
        const observed: *const ObservedClient = @ptrCast(@alignCast(context.?));
        const attempt = observed.failures.begin(.{ .method = input.method, .url = input.uri, .caller = observed.caller });
        const response = observed.inner.send(observed.inner.context, allocator, io, endpoint, input) catch |err| {
            attempt.rejected(err);
            return err;
        };
        attempt.answered(.{ .status = @backingInt(response.status) });
        return response;
    }
};

/// Parses an absolute URL, or a relative one below `page_url`, and removes its
/// dot segments. The result borrows the buffer.
fn resolve(buffer: []u8, url: []const u8) ?std.Uri {
    // Resolution would otherwise read a malformed absolute URL as a path.
    if (hasScheme(url)) _ = std.Uri.parse(url) catch return null;
    @memcpy(buffer[0..url.len], url);
    var rest = buffer;
    const base = std.Uri.parse(page_url) catch unreachable;
    const uri = std.Uri.resolveInPlace(base, url.len, &rest) catch return null;
    const host = if (uri.host) |component| bytes(component) else "";
    if (std.mem.findAny(u8, host, " \t\r\n") != null) return null;
    return if (host.len == 0 and defaultPort(uri.scheme) != null) null else uri;
}

fn hasScheme(url: []const u8) bool {
    if (url.len == 0 or !std.ascii.isAlphabetic(url[0])) return false;
    for (url) |byte| switch (byte) {
        ':' => return true,
        'a'...'z', 'A'...'Z', '0'...'9', '+', '-', '.' => {},
        else => return false,
    };
    return false;
}

/// Null for a scheme other than HTTP.
fn defaultPort(scheme: []const u8) ?u16 {
    if (std.ascii.eqlIgnoreCase(scheme, "https")) return 443;
    return if (std.ascii.eqlIgnoreCase(scheme, "http")) 80 else null;
}

/// Two spellings of an HTTP URL share a key when they differ only in the case
/// of the scheme and host, a default port, an empty path or dot segments.
fn identify(method: std.http.Method, url: std.Uri) Key {
    const standard_port = defaultPort(url.scheme);
    var hash: Sha256 = .init(.{});
    hash.update(@tagName(method));
    hash.update(" ");
    updateLower(&hash, url.scheme);
    hash.update("://");
    for ([_]?std.Uri.Component{ url.user, url.password }) |credential| if (credential) |component| {
        hash.update(bytes(component));
        hash.update("@");
    };
    const host = if (url.host) |component| bytes(component) else "";
    if (standard_port != null) updateLower(&hash, host) else hash.update(host);
    hash.update(&std.mem.toBytes(std.mem.nativeToBig(u16, url.port orelse standard_port orelse 0)));
    const path = bytes(url.path);
    hash.update(if (path.len == 0) "/" else path);
    for ([_][]const u8{ "?", "#" }, [_]?std.Uri.Component{ url.query, url.fragment }) |mark, part| if (part) |component| {
        hash.update(mark);
        hash.update(bytes(component));
    };
    var key: Key = undefined;
    hash.final(&key);
    return key;
}

fn updateLower(hash: *Sha256, text: []const u8) void {
    for (text) |byte| hash.update(&.{std.ascii.toLower(byte)});
}

fn bytes(component: std.Uri.Component) []const u8 {
    return switch (component) {
        .raw, .percent_encoded => |text| text,
    };
}

test {
    _ = @import("fetch_failures_conformance.zig");
}
