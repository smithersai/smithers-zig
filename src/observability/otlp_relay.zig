//! Bounded OTLP/HTTP JSON intake for an injected server logger.
const std = @import("std");
const canonical = @import("../canonical.zig");
const journal = @import("../journal.zig");
const text = @import("../text_decode.zig");
const common = @import("common.zig");
const metric = @import("metric.zig");
const record = @import("record.zig");
const model = @import("otlp_relay_model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Signal = common.Signal;
pub const severityLevel = model.severityLevel;
pub const default_max_body_bytes = 256 * 1024;
pub const default_max_records = 1_000;
pub const max_nesting = 64;

pub const Allowlist = struct { records: []const []const u8, fields: []const []const u8 };
pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    max_records: usize = default_max_records,
    allow: ?Allowlist = null,
};

pub const Request = struct { method: []const u8, url: []const u8, body: *Io.Reader };
pub const Line = struct { level: record.Level, message: ?Json, annotations: std.json.ObjectMap };
pub const Counts = struct { signal: Signal, relayed: usize, not_allowed: usize, over_limit: usize };
pub const Error = Allocator.Error || Io.Cancelable || error{ RelayLogFailed, RelayMetricFailed, RelayRedactionFailed };
pub const Services = struct {
    redactor: journal.Redactor,
    logger: Logger,
    metrics: Metrics,

    pub const Logger = struct {
        context: ?*anyopaque,
        emit: *const fn (?*anyopaque, Io, Line) (Io.Cancelable || error{RelayLogFailed})!void,
    };

    pub const Metrics = struct {
        context: ?*anyopaque,
        update: *const fn (?*anyopaque, Io, Counts) (Io.Cancelable || error{RelayMetricFailed})!void,

        pub fn registry(target: *metric.Registry) Metrics {
            return .{ .context = target, .update = recordCounts };
        }

        fn recordCounts(context: ?*anyopaque, io: Io, counts: Counts) (Io.Cancelable || error{RelayMetricFailed})!void {
            const target: *metric.Registry = @ptrCast(@alignCast(context orelse return error.RelayMetricFailed));
            try io.checkCancel();
            target.addRelayed(counts.signal, counts.relayed);
            target.addRelayLoss(counts.signal, .not_allowed, counts.not_allowed);
            target.addRelayLoss(counts.signal, .over_limit, counts.over_limit);
        }
    };
};

pub const Status = enum(u16) {
    ok = 200,
    bad_request = 400,
    not_found = 404,
    method_not_allowed = 405,
    payload_too_large = 413,
};

pub const Response = struct {
    status: Status,
    counts: ?Counts = null,
    max_records: usize = 0,

    pub fn allow(response: Response) ?[]const u8 {
        return if (response.status == .method_not_allowed) "POST" else null;
    }

    pub fn writeBody(response: Response, writer: *Io.Writer) Io.Writer.Error!void {
        const counts = response.counts orelse return;
        if (counts.not_allowed == 0 and counts.over_limit == 0) return writer.writeAll("{}");
        const field = switch (counts.signal) {
            .logs => "rejectedLogRecords",
            .traces => "rejectedSpans",
            .metrics => "rejectedDataPoints",
        };
        try writer.print("{{\"partialSuccess\":{{\"{s}\":{d},\"errorMessage\":\"", .{ field, counts.not_allowed + counts.over_limit });
        if (counts.not_allowed != 0) try writer.print("dropped {d} records off the allowlist", .{counts.not_allowed});
        if (counts.over_limit != 0) {
            if (counts.not_allowed != 0) try writer.writeAll("; ");
            try writer.print("relayed the first {d} records", .{response.max_records});
        }
        try writer.writeAll("\"}}");
    }
};

/// The logger borrows a line only during its callback. Parse, validate and
/// redact the entire selected batch before making it visible to that sink.
pub fn serve(allocator: Allocator, io: Io, options: Options, request: Request, services: Services) Error!Response {
    const signal = route(request.url) orelse return .{ .status = .not_found };
    if (!std.mem.eql(u8, request.method, "POST")) return .{ .status = .method_not_allowed };
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const bytes = read(arena, io, request.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        error.TooLarge => return .{ .status = .payload_too_large },
        error.ReadFailed => return .{ .status = .bad_request },
    };
    var corrected: std.ArrayList(u8) = .empty;
    const document = text.stripBom(try text.replaceInvalidText(arena, &corrected, bytes));
    const parsed = canonical.parseLegacyDocument(arena, document, .{
        .max_bytes = document.len,
        .max_depth = max_nesting,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .status = .bad_request },
    };
    defer parsed.deinit();
    const drafts = model.drafts(arena, io, signal, parsed.value) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        error.InvalidOtlpJson => return .{ .status = .bad_request },
    };
    var allowed = try Allowed.init(arena, options.allow);
    defer if (allowed) |*lists| lists.deinit(arena);
    var counts: Counts = .{ .signal = signal, .relayed = 0, .not_allowed = 0, .over_limit = 0 };
    var lines = try std.ArrayList(Line).initCapacity(arena, @min(options.max_records, drafts.len));
    defer lines.deinit(arena);
    for (drafts) |draft| {
        try io.checkCancel();
        if (allowed) |lists| {
            const name = draft.name orelse .null;
            if (name != .string or !lists.records.contains(name.string)) {
                counts.not_allowed += 1;
                continue;
            }
        }
        if (lines.items.len == options.max_records) {
            counts.over_limit += 1;
            continue;
        }
        lines.appendAssumeCapacity(try finish(arena, services.redactor, document.len, allowed, draft));
    }
    for (lines.items) |line| {
        try io.checkCancel();
        try services.logger.emit(services.logger.context, io, line);
    }
    counts.relayed = lines.items.len;
    try services.metrics.update(services.metrics.context, io, counts);
    return .{ .status = .ok, .counts = counts, .max_records = options.max_records };
}

const Allowed = struct {
    records: std.StringHashMapUnmanaged(void) = .empty,
    fields: std.StringHashMapUnmanaged(void) = .empty,

    fn init(arena: Allocator, allow: ?Allowlist) Allocator.Error!?Allowed {
        const list = allow orelse return null;
        var allowed: Allowed = .{};
        errdefer allowed.deinit(arena);
        for (list.records) |name| try allowed.records.put(arena, name, {});
        for (list.fields) |name| try allowed.fields.put(arena, name, {});
        return allowed;
    }

    fn deinit(allowed: *Allowed, arena: Allocator) void {
        allowed.records.deinit(arena);
        allowed.fields.deinit(arena);
    }
};

fn finish(arena: Allocator, redactor: journal.Redactor, input_bytes: usize, allowed: ?Allowed, draft: model.Draft) Error!Line {
    const budget = (input_bytes *| max_nesting) +| 1024;
    var fields: Json = .{ .object = draft.fields };
    if (allowed) |lists| {
        var selected: std.json.ObjectMap = .empty;
        for (draft.fields.keys(), draft.fields.values()) |key, value| {
            if (lists.fields.contains(key)) try selected.put(arena, key, value);
        }
        fields = .{ .object = selected };
    }
    const safe = try redact(arena, redactor, fields, budget);
    if (safe != .object) return error.RelayRedactionFailed;
    return .{
        .level = draft.level,
        .message = if (draft.name) |name| try redact(arena, redactor, name, budget) else null,
        .annotations = safe.object,
    };
}

fn redact(arena: Allocator, redactor: journal.Redactor, value: Json, budget: usize) Error!Json {
    return redactor.apply(arena, value, budget) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => error.RelayRedactionFailed,
    };
}

fn route(url: []const u8) ?Signal {
    const path = url[0 .. std.mem.findScalar(u8, url, '?') orelse url.len];
    if (std.mem.endsWith(u8, path, "/v1/logs")) return .logs;
    if (std.mem.endsWith(u8, path, "/v1/traces")) return .traces;
    if (std.mem.endsWith(u8, path, "/v1/metrics")) return .metrics;
    return null;
}

fn read(arena: Allocator, io: Io, body: *Io.Reader, limit: usize) (Allocator.Error || Io.Cancelable || error{ TooLarge, ReadFailed })![]const u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(arena);
    var buffer: [4096]u8 = undefined;
    while (true) {
        try io.checkCancel();
        const length = @min(buffer.len, (limit - output.items.len) +| 1);
        const consumed = body.readSliceShort(buffer[0..length]) catch {
            try io.checkCancel();
            return error.ReadFailed;
        };
        if (consumed > limit - output.items.len) return error.TooLarge;
        try output.appendSlice(arena, buffer[0..consumed]);
        if (consumed < length) return output.toOwnedSlice(arena);
    }
}

test {
    _ = @import("otlp_relay_conformance.zig");
}
