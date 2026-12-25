//! OTLP/HTTP JSON envelopes, bounded requests, and observable loss.
const std = @import("std");
const common = @import("common.zig");
const endpoint = @import("endpoint.zig");
const resource = @import("resource.zig");
const metrics = @import("metric.zig");
pub const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const ObjectMap = std.json.ObjectMap;
const Signal = common.Signal;

pub const max_request_bytes = 1024 * 1024;
pub const maximum_envelope_bytes = 8 * 1024;
pub const reserved_batch_bytes = max_request_bytes - resource.maximum_resource_bytes - maximum_envelope_bytes;
pub const default_service_name = "flows";
pub const default_service_version = "1.0.0-rc.24";

const max_in_flight = 4;
const attempts = 4;
const request_timeout_ms = 10_000;
const diagnostic_interval_ms = 60_000;

pub const Header = struct { name: []const u8, value: []const u8 };

pub const OwnedHeaders = struct {
    arena: std.heap.ArenaAllocator,
    values: []const Header,

    pub fn deinit(headers: *OwnedHeaders) void {
        for (headers.values) |item| std.crypto.secureZero(u8, @constCast(item.value));
        headers.arena.deinit();
    }
};

/// Parses the supplied OTEL_EXPORTER_OTLP_HEADERS value. The environment is read by the caller.
pub fn parseHeaders(allocator: Allocator, input: []const u8) Allocator.Error!OwnedHeaders {
    var owned = std.heap.ArenaAllocator.init(allocator);
    errdefer owned.deinit();
    const arena = owned.allocator();
    var map: std.StringArrayHashMapUnmanaged([]u8) = .empty;
    errdefer for (map.values()) |value| std.crypto.secureZero(u8, value);
    var pairs = std.mem.splitScalar(u8, input, ',');
    while (pairs.next()) |pair| {
        const separator = std.mem.findScalar(u8, pair, '=') orelse continue;
        const name = std.mem.trim(u8, pair[0..separator], " \t\r\n");
        if (name.len == 0) continue;
        const raw = std.mem.trim(u8, pair[separator + 1 ..], " \t\r\n");
        const key = try arena.dupe(u8, name);
        const value = try decodedHeader(arena, raw);
        errdefer std.crypto.secureZero(u8, value);
        const slot = try map.getOrPut(arena, key);
        if (slot.found_existing) std.crypto.secureZero(u8, slot.value_ptr.*);
        slot.value_ptr.* = value;
    }
    const values = try arena.alloc(Header, map.count());
    for (map.keys(), map.values(), values) |name, value, *out| out.* = .{ .name = name, .value = value };
    return .{ .arena = owned, .values = values };
}

fn decodedHeader(allocator: Allocator, text: []const u8) Allocator.Error![]u8 {
    var index: usize = 0;
    while (std.mem.findScalarPos(u8, text, index, '%')) |escape| {
        if (text.len - escape < 3 or !std.ascii.isHex(text[escape + 1]) or !std.ascii.isHex(text[escape + 2])) {
            return allocator.dupe(u8, text);
        }
        index = escape + 3;
    }
    const copied = try allocator.dupe(u8, text);
    const decoded = std.Uri.percentDecodeInPlace(copied);
    if (std.unicode.utf8ValidateSlice(decoded)) {
        std.crypto.secureZero(u8, copied[0 .. copied.len - decoded.len]);
        return decoded;
    }
    std.crypto.secureZero(u8, copied);
    return allocator.dupe(u8, text);
}

pub const Transport = struct {
    context: *anyopaque,
    /// Send one cancelable POST before its deadline, with redirects disabled and no response-body read.
    post: *const fn (*anyopaque, std.Io, Request) SendError!Answer,

    pub const SendError = error{ Canceled, TimedOut, Temporary, Failed };
    pub const Answer = struct { status: u16, retry_after_ms: ?u32 = null };
    pub const Request = struct { url: []const u8, headers: []const Header, body: []const u8, timeout: std.Io.Timeout };
};

pub const Privacy = struct {
    context: ?*anyopaque,
    encode: *const fn (?*anyopaque, Allocator, Json, usize) EncodeError![]u8,
    sensitive_key: *const fn ([]const u8) bool,

    pub const EncodeError = Allocator.Error || std.Io.Cancelable || error{ Oversized, InvalidTelemetry };
};

pub const Diagnostic = struct {
    reason: metrics.ExportLoss,
    request_bytes: usize,
    byte_limit: usize,
    dropped: u64,
    status: ?u16 = null,

    pub const code = "otlp_export_discarded";
};

pub const Reporter = struct {
    context: *anyopaque,
    warn: *const fn (*anyopaque, Diagnostic) void,
};

pub const Options = struct {
    base_url: []const u8,
    headers: []const Header = &.{},
    plaintext_headers: []const []const u8 = &.{},
    scope_name: []const u8 = "smithers-zig",
    scope_version: ?[]const u8 = null,
    max_bytes: usize = max_request_bytes,
    /// Spans, log records or metric data points in one request. A metric with
    /// more points is spread over requests.
    max_records: usize = 1000,
    reporter: ?Reporter = null,
};

pub const InitError = Allocator.Error || endpoint.InvalidExporterEndpoint || resource.InvalidResourceConfiguration ||
    std.Io.Cancelable || error{InvalidOtlpOptions};

pub const Exporter = struct {
    arena: std.heap.ArenaAllocator,
    allocator: Allocator,
    endpoint: endpoint.Endpoint,
    options: Options,
    resource_json: []const u8,
    scope_json: []const u8,
    transport: Transport,
    privacy: Privacy,
    clock: common.Clock,
    registry: *metrics.Registry,
    in_flight: std.atomic.Value(usize) = .init(0),
    next_warning_ms: std.atomic.Value(i64) = .init(std.math.minInt(i64)),

    /// Counts records as `Options.max_records` does, so a metric counts once
    /// for each of its data points.
    pub const Receipt = struct {
        records_sent: usize = 0,
        records_dropped: usize = 0,
        successful_requests: usize = 0,
        transport_failure: bool = false,
    };

    /// An admitted, detached record owned by the exporter's allocator.
    pub const Captured = struct {
        bytes: []u8,
        /// The data points a metric holds. Any other record counts once.
        records: usize = 1,
    };

    pub fn init(
        allocator: Allocator,
        options: Options,
        configured_resource: resource.Resource,
        privacy: Privacy,
        transport: Transport,
        clock: common.Clock,
        registry: *metrics.Registry,
    ) InitError!Exporter {
        if (options.max_bytes == 0 or options.max_records == 0 or options.scope_name.len == 0 or
            !common.validText(options.scope_name, resource.maximum_identity_length)) return error.InvalidOtlpOptions;
        if (options.scope_version) |version| {
            if (version.len == 0 or !common.validText(version, resource.maximum_identity_length)) return error.InvalidOtlpOptions;
        }
        if (configured_resource.json.len > resource.maximum_resource_bytes) return error.InvalidResourceConfiguration;
        const target = try endpoint.Endpoint.decode(options.base_url);
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var copied = options;
        copied.max_bytes = @min(options.max_bytes, max_request_bytes);
        copied.base_url = try scratch.dupe(u8, target.base_url);
        copied.headers = try copyHeaders(scratch, target, options, privacy);
        copied.plaintext_headers = &.{};
        errdefer scrub(copied.headers);
        copied.scope_name = try scratch.dupe(u8, options.scope_name);
        if (options.scope_version) |version| copied.scope_version = try scratch.dupe(u8, version);
        const decoded = std.json.parseFromSliceLeaky(Json, scratch, configured_resource.json, .{}) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.InvalidResourceConfiguration,
            };
        };
        if (decoded != .object) return error.InvalidResourceConfiguration;
        const encoded = privacy.encode(privacy.context, scratch, decoded, resource.maximum_resource_bytes) catch |err| {
            return switch (err) {
                error.OutOfMemory, error.Canceled => |specific| specific,
                else => error.InvalidResourceConfiguration,
            };
        };
        if (encoded.len > resource.maximum_resource_bytes) return error.InvalidResourceConfiguration;
        var scope_fields: std.json.ObjectMap = .empty;
        try scope_fields.put(scratch, "name", .{ .string = copied.scope_name });
        if (copied.scope_version) |version| try scope_fields.put(scratch, "version", .{ .string = version });
        const scope_value: Json = .{ .object = scope_fields };
        const scope_json = privacy.encode(privacy.context, scratch, scope_value, maximum_envelope_bytes) catch |err| {
            return switch (err) {
                error.OutOfMemory, error.Canceled => |specific| specific,
                else => error.InvalidOtlpOptions,
            };
        };
        var owned_endpoint = target;
        owned_endpoint.base_url = copied.base_url;
        return .{
            .arena = arena,
            .allocator = allocator,
            .endpoint = owned_endpoint,
            .options = copied,
            .resource_json = encoded,
            .scope_json = scope_json,
            .transport = transport,
            .privacy = privacy,
            .clock = clock,
            .registry = registry,
        };
    }

    pub fn deinit(exporter: *Exporter) void {
        scrub(exporter.options.headers);
        exporter.arena.deinit();
    }

    pub fn exportRecords(
        exporter: *Exporter,
        io: std.Io,
        signal: Signal,
        records: []const Json,
    ) (Allocator.Error || std.Io.Cancelable)!Receipt {
        var report: Receipt = .{};
        try exporter.exportBatch(io, signal, records, null, &report);
        return report;
    }

    pub fn capture(exporter: *Exporter, io: std.Io, signal: Signal, record: Json, budget: usize) (Allocator.Error || std.Io.Cancelable)!?Captured {
        const available = @min(budget, exporter.recordBudget(signal));
        const encoded = exporter.encodeRecord(record, available) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |specific| return specific,
            error.Oversized, error.InvalidTelemetry => {
                exporter.loss(io, if (err == error.Oversized) .oversized else .transform, 0, null);
                return null;
            },
        };
        return .{ .bytes = encoded, .records = recordCount(signal, record) };
    }

    fn encodeRecord(exporter: *Exporter, record: Json, available: usize) Privacy.EncodeError![]u8 {
        const privacy = exporter.privacy;
        const encoded = try privacy.encode(privacy.context, exporter.allocator, record, available);
        if (encoded.len <= available) return encoded;
        exporter.allocator.free(encoded);
        return error.Oversized;
    }

    pub fn recordBudget(exporter: *const Exporter, signal: Signal) usize {
        return exporter.options.max_bytes -| (std.fmt.count(envelope, exporter.envelopeArgs(signal)) + suffix.len);
    }

    /// Retains partial receipts on cancellation. Only pass records admitted by capture.
    pub fn exportCaptured(exporter: *Exporter, io: std.Io, signal: Signal, records: []const Captured, deadline: ?std.Io.Clock.Timestamp, report: *Receipt) (Allocator.Error || std.Io.Cancelable)!void {
        return exporter.exportBatch(io, signal, records, deadline, report);
    }

    pub fn exportSnapshot(exporter: *Exporter, io: std.Io, signal: Signal, records: []const Json, deadline: ?std.Io.Clock.Timestamp, report: *Receipt) (Allocator.Error || std.Io.Cancelable)!void {
        return exporter.exportBatch(io, signal, records, deadline, report);
    }

    fn exportBatch(exporter: *Exporter, io: std.Io, signal: Signal, records: anytype, deadline: ?std.Io.Clock.Timestamp, report: *Receipt) (Allocator.Error || std.Io.Cancelable)!void {
        if (records.len == 0) return;
        const total = countRecords(signal, records);
        if (!exporter.tryPermit()) {
            exporter.loss(io, .saturated, 0, null);
            report.records_dropped = total;
            return;
        }
        defer _ = exporter.in_flight.fetchSub(1, .monotonic);
        const target = try exporter.endpoint.signalUrl(exporter.allocator, signal);
        defer exporter.allocator.free(target);
        var batch = try Batch.init(exporter, signal);
        defer batch.deinit(exporter.allocator);
        for (records) |item| {
            const settled = if (@TypeOf(item) == Captured)
                try exporter.enqueueCaptured(io, target, &batch, report, item, deadline)
            else if (recordCount(signal, item) > 1)
                try exporter.enqueueMetric(io, target, &batch, report, item, deadline)
            else single: {
                const captured = (try exporter.capture(io, signal, item, std.math.maxInt(usize))) orelse {
                    report.records_dropped += 1;
                    continue;
                };
                defer exporter.allocator.free(captured.bytes);
                break :single try exporter.enqueue(io, target, &batch, report, captured, deadline);
            };
            if (settled) continue;
            report.records_dropped = total - report.records_sent;
            return;
        }
        if (!try exporter.flush(io, target, &batch, report, deadline)) {
            report.records_dropped = total - report.records_sent;
        }
    }

    fn enqueueCaptured(
        exporter: *Exporter,
        io: std.Io,
        target: []const u8,
        batch: *Batch,
        report: *Receipt,
        captured: Captured,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Allocator.Error || std.Io.Cancelable)!bool {
        if (captured.records > 1 and !exporter.fits(batch, captured)) {
            const metric = std.json.parseFromSlice(Json, exporter.allocator, captured.bytes, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                // The policy wrote something other than the metric it was given.
                else => return exporter.enqueue(io, target, batch, report, captured, deadline),
            };
            defer metric.deinit();
            if (recordCount(.metrics, metric.value) == captured.records)
                return exporter.enqueuePoints(io, target, batch, report, metric.value, deadline);
        }
        return exporter.enqueue(io, target, batch, report, captured, deadline);
    }

    fn enqueueMetric(
        exporter: *Exporter,
        io: std.Io,
        target: []const u8,
        batch: *Batch,
        report: *Receipt,
        metric: Json,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Allocator.Error || std.Io.Cancelable)!bool {
        whole: {
            const encoded = exporter.encodeRecord(metric, exporter.recordBudget(.metrics)) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |specific| return specific,
                error.Oversized, error.InvalidTelemetry => break :whole,
            };
            defer exporter.allocator.free(encoded);
            const captured: Captured = .{ .bytes = encoded, .records = recordCount(.metrics, metric) };
            if (!exporter.fits(batch, captured)) break :whole;
            return exporter.enqueue(io, target, batch, report, captured, deadline);
        }
        return exporter.enqueuePoints(io, target, batch, report, metric, deadline);
    }

    /// Admits a metric one point at a time and joins neighbours that share a
    /// request back into one metric.
    fn enqueuePoints(
        exporter: *Exporter,
        io: std.Io,
        target: []const u8,
        batch: *Batch,
        report: *Receipt,
        metric: Json,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Allocator.Error || std.Io.Cancelable)!bool {
        const allocator = exporter.allocator;
        const series = pointsOf(metric).?;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const empty = try withPoints(scratch.allocator(), metric, series.kind, &.{});
        const shell: ?[]const u8 = exporter.encodeRecord(empty, exporter.recordBudget(.metrics)) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |specific| return specific,
            error.Oversized, error.InvalidTelemetry => null,
        };
        defer if (shell) |bytes| allocator.free(bytes);
        var single: std.heap.ArenaAllocator = .init(allocator);
        defer single.deinit();
        var joinable = false;
        for (series.points) |point| {
            _ = single.reset(.retain_capacity);
            const one = try withPoints(single.allocator(), metric, series.kind, &.{point});
            const captured = (try exporter.capture(io, .metrics, one, std.math.maxInt(usize))) orelse {
                report.records_dropped += 1;
                continue;
            };
            defer allocator.free(captured.bytes);
            const found = if (shell) |bytes| Insertion.find(captured.bytes, bytes) else null;
            if (joinable) if (found) |insertion| {
                const size = batch.bytes.items.len +| insertion.point.len +| 1 +| suffix.len;
                if (batch.records < exporter.options.max_records and size <= exporter.options.max_bytes) {
                    try batch.bytes.ensureUnusedCapacity(allocator, insertion.point.len + 1);
                    batch.bytes.items.len -= insertion.tail.len;
                    batch.bytes.appendAssumeCapacity(',');
                    batch.bytes.appendSliceAssumeCapacity(insertion.point);
                    batch.bytes.appendSliceAssumeCapacity(insertion.tail);
                    batch.records += 1;
                    continue;
                }
            };
            if (!try exporter.enqueue(io, target, batch, report, captured, deadline)) return false;
            joinable = found != null;
        }
        return true;
    }

    fn fits(exporter: *const Exporter, batch: *const Batch, captured: Captured) bool {
        const total = batch.bytes.items.len +| captured.bytes.len +| suffix.len +| @intFromBool(batch.records != 0);
        return captured.records <= exporter.options.max_records -| batch.records and total <= exporter.options.max_bytes;
    }

    fn enqueue(
        exporter: *Exporter,
        io: std.Io,
        target: []const u8,
        batch: *Batch,
        report: *Receipt,
        captured: Captured,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Allocator.Error || std.Io.Cancelable)!bool {
        const encoded = captured.bytes;
        const available = exporter.options.max_bytes -| (batch.prefix.len + suffix.len);
        if (encoded.len > available) {
            exporter.loss(io, .oversized, encoded.len, null);
            report.records_dropped += captured.records;
            return true;
        }
        if (!exporter.fits(batch, captured)) {
            if (!try exporter.flush(io, target, batch, report, deadline)) return false;
        }
        if (batch.records != 0) try batch.bytes.append(exporter.allocator, ',');
        try batch.bytes.appendSlice(exporter.allocator, encoded);
        batch.records += captured.records;
        return true;
    }

    fn flush(
        exporter: *Exporter,
        io: std.Io,
        target: []const u8,
        batch: *Batch,
        report: *Receipt,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Allocator.Error || std.Io.Cancelable)!bool {
        if (batch.records == 0) return true;
        try batch.bytes.appendSlice(exporter.allocator, suffix);
        switch (try exporter.deliver(io, target, batch.bytes.items, deadline)) {
            .delivered => {},
            .stalled => return false,
            .failed => {
                report.transport_failure = true;
                return false;
            },
        }
        report.successful_requests += 1;
        report.records_sent += batch.records;
        batch.bytes.items.len = batch.prefix.len;
        batch.records = 0;
        return true;
    }

    const Delivery = enum { delivered, stalled, failed };

    fn deliver(exporter: *Exporter, io: std.Io, target: []const u8, bytes: []const u8, deadline: ?std.Io.Clock.Timestamp) std.Io.Cancelable!Delivery {
        for (0..attempts) |attempt| {
            const transport_deadline: std.Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(request_timeout_ms) });
            const timeout = if (deadline) |bound| blk: {
                if (bound.untilNow(io).raw.nanoseconds >= 0) {
                    exporter.loss(io, .stalled, bytes.len, null);
                    return .stalled;
                }
                break :blk if (bound.raw.nanoseconds < transport_deadline.raw.nanoseconds) bound else transport_deadline;
            } else transport_deadline;
            const response = exporter.transport.post(exporter.transport.context, io, .{
                .url = target,
                .headers = exporter.options.headers,
                .body = bytes,
                .timeout = .{ .deadline = timeout },
            }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.TimedOut => {
                    exporter.loss(io, .stalled, bytes.len, null);
                    return .stalled;
                },
                error.Temporary => {
                    if (attempt + 1 < attempts) {
                        if (!try exporter.retryDelay(io, bytes, backoff(attempt, null), deadline)) return .stalled;
                        continue;
                    }
                    exporter.loss(io, .failed, bytes.len, null);
                    return .failed;
                },
                error.Failed => {
                    exporter.loss(io, .failed, bytes.len, null);
                    return .failed;
                },
            };
            if (response.status >= 200 and response.status < 300) return .delivered;
            if (transient(response.status) and attempt + 1 < attempts) {
                if (!try exporter.retryDelay(io, bytes, backoff(attempt, response.retry_after_ms), deadline)) return .stalled;
                continue;
            }
            exporter.loss(io, .refused, bytes.len, response.status);
            return .failed;
        }
        return .failed;
    }

    fn retryDelay(exporter: *Exporter, io: std.Io, bytes: []const u8, duration: u32, deadline: ?std.Io.Clock.Timestamp) std.Io.Cancelable!bool {
        if (deadline) |bound| {
            if (bound.durationFromNow(io).raw.nanoseconds <= @as(i96, duration) * std.time.ns_per_ms) {
                exporter.loss(io, .stalled, bytes.len, null);
                return false;
            }
        }
        try exporter.clock.sleep(io, duration);
        return true;
    }

    fn tryPermit(exporter: *Exporter) bool {
        var active = exporter.in_flight.load(.monotonic);
        while (active < max_in_flight) {
            active = exporter.in_flight.cmpxchgWeak(active, active + 1, .monotonic, .monotonic) orelse return true;
        }
        return false;
    }

    pub fn loss(exporter: *Exporter, io: std.Io, reason: metrics.ExportLoss, bytes: usize, status: ?u16) void {
        const dropped = exporter.registry.add(.observability_otlp_dropped, 1);
        const reporter = exporter.options.reporter orelse return;
        const now = exporter.clock.nowMillis(io);
        var expected = exporter.next_warning_ms.load(.monotonic);
        while (now >= expected) {
            expected = exporter.next_warning_ms.cmpxchgWeak(
                expected,
                now +| diagnostic_interval_ms,
                .monotonic,
                .monotonic,
            ) orelse {
                reporter.warn(reporter.context, .{
                    .reason = reason,
                    .request_bytes = bytes,
                    .byte_limit = exporter.options.max_bytes,
                    .dropped = dropped,
                    .status = status,
                });
                return;
            };
        }
    }

    fn envelopeArgs(exporter: *const Exporter, signal: Signal) struct { []const u8, []const u8, []const u8, []const u8, []const u8 } {
        const names = switch (signal) {
            .logs => [3][]const u8{ "resourceLogs", "scopeLogs", "logRecords" },
            .metrics => [3][]const u8{ "resourceMetrics", "scopeMetrics", "metrics" },
            .traces => [3][]const u8{ "resourceSpans", "scopeSpans", "spans" },
        };
        return .{ names[0], exporter.resource_json, names[1], exporter.scope_json, names[2] };
    }
};

const suffix = "]}]}]}";
const envelope = "{{\"{s}\":[{{\"resource\":{s},\"{s}\":[{{\"scope\":{s},\"{s}\":[";

const Batch = struct {
    prefix: []u8,
    bytes: std.ArrayList(u8) = .empty,
    records: usize = 0,

    fn init(exporter: *Exporter, signal: Signal) Allocator.Error!Batch {
        const prefix = try std.fmt.allocPrint(exporter.allocator, envelope, exporter.envelopeArgs(signal));
        errdefer exporter.allocator.free(prefix);
        var batch: Batch = .{ .prefix = prefix };
        try batch.bytes.appendSlice(exporter.allocator, prefix);
        return batch;
    }

    fn deinit(batch: *Batch, allocator: Allocator) void {
        batch.bytes.deinit(allocator);
        allocator.free(batch.prefix);
    }
};

/// Where a metric with one point differs from the same metric with none.
const Insertion = struct {
    point: []const u8,
    tail: []const u8,

    /// Null when the privacy policy did not encode both metrics alike.
    fn find(one: []const u8, shell: []const u8) ?Insertion {
        const split = std.mem.findDiff(u8, one, shell) orelse return null;
        if (one.len <= shell.len or split == shell.len) return null;
        const tail = shell[split..];
        if (!std.mem.endsWith(u8, one, tail)) return null;
        return .{ .point = one[split .. one.len - tail.len], .tail = tail };
    }
};

const Points = struct { kind: []const u8, points: []const Json };

/// The first point list with a point in it. A metric without one stays a single record.
fn pointsOf(metric: Json) ?Points {
    if (metric != .object) return null;
    for ([_][]const u8{ "sum", "gauge", "histogram", "exponentialHistogram", "summary" }) |kind| {
        const data = metric.object.get(kind) orelse continue;
        if (data != .object) continue;
        const points = data.object.get("dataPoints") orelse continue;
        if (points == .array and points.array.items.len != 0) return .{ .kind = kind, .points = points.array.items };
    }
    return null;
}

fn withPoints(arena: Allocator, metric: Json, kind: []const u8, points: []const Json) Allocator.Error!Json {
    var list = try std.json.Array.initCapacity(arena, points.len);
    list.appendSliceAssumeCapacity(points);
    var data: ObjectMap = try metric.object.get(kind).?.object.clone(arena);
    try data.put(arena, "dataPoints", .{ .array = list });
    var copy: ObjectMap = try metric.object.clone(arena);
    try copy.put(arena, kind, .{ .object = data });
    return .{ .object = copy };
}

fn recordCount(signal: Signal, record: Json) usize {
    if (signal != .metrics) return 1;
    return if (pointsOf(record)) |series| series.points.len else 1;
}

/// How many records a batch of `Json` or `Exporter.Captured` holds, counted as
/// `Options.max_records` counts them.
pub fn countRecords(signal: Signal, records: anytype) usize {
    var total: usize = 0;
    for (records) |record| total += if (@TypeOf(record) == Exporter.Captured) record.records else recordCount(signal, record);
    return total;
}

fn backoff(attempt: usize, hint: ?u32) u32 {
    return @min(request_timeout_ms, hint orelse (@as(u32, 200) << @as(u5, @intCast(attempt))));
}

fn transient(status: u16) bool {
    return status == 408 or status == 429 or (status >= 500 and status < 600);
}

fn copyHeaders(
    arena: Allocator,
    target: endpoint.Endpoint,
    options: Options,
    privacy: Privacy,
) InitError![]const Header {
    const headers = try arena.alloc(Header, options.headers.len + 1);
    var written: usize = 0;
    errdefer scrub(headers[0..written]);
    for (options.headers) |header| {
        if (!validHeader(header)) return error.InvalidOtlpOptions;
        if (!target.secure and !target.loopback and
            (privacy.sensitive_key(header.name) or !listed(options.plaintext_headers, header.name)))
        {
            return error.InvalidExporterEndpoint;
        }
        if (std.ascii.eqlIgnoreCase(header.name, "content-type") or
            std.ascii.eqlIgnoreCase(header.name, "content-length")) continue;
        const name = try arena.dupe(u8, header.name);
        const value = try arena.dupe(u8, header.value);
        headers[written] = .{ .name = name, .value = value };
        written += 1;
    }
    headers[written] = .{ .name = "content-type", .value = "application/json" };
    return headers[0 .. written + 1];
}

fn scrub(headers: []const Header) void {
    for (headers) |header| {
        if (std.mem.eql(u8, header.name, "content-type")) continue;
        std.crypto.secureZero(u8, @constCast(header.value));
    }
}

fn validHeader(header: Header) bool {
    if (header.name.len == 0 or header.value.len > 16 * 1024) return false;
    for (header.value) |c| if (c < 0x20 or c == 0x7f) return false;
    for (header.name) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    return true;
}

fn listed(names: []const []const u8, name: []const u8) bool {
    for (names) |item| if (std.ascii.eqlIgnoreCase(item, name)) return true;
    return false;
}

test {
    _ = wire;
    _ = @import("otlp_batch_conformance.zig");
}

test "OTLP header config decodes valid URI bytes, keeps malformed escapes and updates repeated keys" {
    var parsed = try parseHeaders(std.testing.allocator, " tenant = first,ignored, tenant=test%20group,x-mode=bad%XZ");
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 2), parsed.values.len);
    try std.testing.expectEqualStrings("tenant", parsed.values[0].name);
    try std.testing.expectEqualStrings("test group", parsed.values[0].value);
    try std.testing.expectEqualStrings("bad%XZ", parsed.values[1].value);
}
