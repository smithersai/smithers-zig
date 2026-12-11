//! Effect 4.1.1 HTTP trace propagation with explicit request scope and headers.
const std = @import("std");
const scope_api = @import("../scope.zig");
const trace = @import("trace.zig");

const Allocator = std.mem.Allocator;
pub const Header = std.http.Header;

pub const Format = enum { w3c, b3, xb3 };
pub const Remote = struct { format: Format, context: trace.Context };

const Field = enum {
    traceparent,
    b3,
    @"x-b3-traceid",
    @"x-b3-spanid",
    @"x-b3-sampled",
    @"x-b3-flags",
};

const Known = union(enum) {
    absent,
    present: []const u8,
    ambiguous,

    fn value(field: Known) ?[]const u8 {
        return if (field == .present) field.present else null;
    }
};

/// A recognized format with duplicate physical fields is ambiguous. It may
/// fall through to another independently valid format.
pub fn fromHeaders(headers: []const Header) ?Remote {
    var decoder: Decoder = .{};
    for (headers) |header| decoder.add(header);
    return decoder.decode();
}

/// Borrows only recognized headers until decode copies their binary identity.
pub const Decoder = struct {
    const known = std.enums.values(Field);
    fields: [known.len]Known = @splat(.absent),

    pub fn add(decoder: *Decoder, header: Header) void {
        inline for (known) |field| {
            if (std.ascii.eqlIgnoreCase(header.name, @tagName(field))) {
                const slot = &decoder.fields[@backingInt(field)];
                slot.* = if (slot.* == .absent) .{ .present = header.value } else .ambiguous;
            }
        }
    }

    pub fn decode(decoder: *const Decoder) ?Remote {
        const fields = &decoder.fields;
        if (fields[@backingInt(Field.traceparent)].value()) |value| {
            if (w3c(value)) |context| return .{ .format = .w3c, .context = context };
        }
        if (fields[@backingInt(Field.b3)].value()) |value| {
            if (b3(value)) |context| return .{ .format = .b3, .context = context };
        }
        const trace_id = fields[@backingInt(Field.@"x-b3-traceid")].value() orelse return null;
        const span_id = fields[@backingInt(Field.@"x-b3-spanid")].value() orelse return null;
        const sampled = fields[@backingInt(Field.@"x-b3-sampled")];
        const flags = fields[@backingInt(Field.@"x-b3-flags")];
        if (sampled == .ambiguous or flags == .ambiguous) return null;
        const context = xb3(trace_id, span_id, sampled.value(), flags.value()) orelse return null;
        return .{ .format = .xb3, .context = context };
    }
};

pub fn w3c(value: []const u8) ?trace.Context {
    if (value.len != 55 or !std.mem.eql(u8, value[0..3], "00-") or
        value[35] != '-' or value[52] != '-' or !lowerHex(value[53..55])) return null;
    const flags = std.fmt.parseInt(u8, value[53..55], 16) catch return null;
    return external(value[3..35], value[36..52], (flags & 1) != 0, false);
}

pub fn b3(value: []const u8) ?trace.Context {
    if (!validHeaderValue(value)) return null;
    var parts = std.mem.splitScalar(u8, value, '-');
    const trace_id = parts.first();
    const span_id = parts.next() orelse return null;
    const decision = parts.next() orelse "";
    const sampled = decision.len == 0 or equal(decision, "1") or equal(decision, "d");
    return external(trace_id, span_id, sampled, true);
}

pub fn xb3(trace_id: []const u8, span_id: []const u8, decision: ?[]const u8, flags: ?[]const u8) ?trace.Context {
    const debug = flags orelse "";
    const sampled = decision orelse "";
    if (!validHeaderValue(debug) or !validHeaderValue(sampled)) return null;
    return external(trace_id, span_id, equal(debug, "1") or sampled.len == 0 or
        equal(sampled, "1") or equal(sampled, "true"), true);
}

fn external(trace_id: []const u8, span_id: []const u8, sampled: bool, allow_compact: bool) ?trace.Context {
    if (span_id.len != 16 or (trace_id.len != 32 and !(allow_compact and trace_id.len == 16)) or
        !lowerHex(trace_id) or !lowerHex(span_id)) return null;
    return if (trace_id.len == 32)
        trace.Context.external(trace_id, span_id, sampled) catch return null
    else
        trace.Context.compact(trace_id, span_id, sampled) catch return null;
}

fn equal(value: []const u8, expected: []const u8) bool {
    return std.mem.eql(u8, value, expected);
}

fn lowerHex(value: []const u8) bool {
    for (value) |char| switch (char) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn validHeaderValue(value: []const u8) bool {
    if (value.len > 4096) return false;
    for (value) |char| switch (char) {
        '\t', ' '...'+', '-'...'~' => {},
        else => return false,
    };
    return true;
}

pub const EncodeError = error{InvalidSpanIdentity};

pub const Encoded = struct {
    traceparent: [55]u8,
    compact_b3: [68]u8,
    b3_len: usize,

    /// The returned descriptors borrow this stable encoded value.
    pub fn headers(encoded: *const Encoded) [2]Header {
        return .{
            .{ .name = "b3", .value = encoded.compact_b3[0..encoded.b3_len] },
            .{ .name = "traceparent", .value = &encoded.traceparent },
        };
    }
};

pub fn encode(context: trace.Context, parent_span_id: ?[8]u8) EncodeError!Encoded {
    if (!context.isValid()) return error.InvalidSpanIdentity;
    const trace_id = std.fmt.bytesToHex(context.ids.trace_id, .lower);
    const span_id = std.fmt.bytesToHex(context.ids.span_id, .lower);
    const compact_id = if (context.trace_id_width == .compact) trace_id[16..] else &trace_id;
    const decision: u8 = if (context.sampled) '1' else '0';
    var encoded: Encoded = .{ .traceparent = undefined, .compact_b3 = @splat(0), .b3_len = compact_id.len + 19 };
    @memcpy(encoded.compact_b3[0..compact_id.len], compact_id);
    encoded.compact_b3[compact_id.len] = '-';
    @memcpy(encoded.compact_b3[compact_id.len + 1 ..][0..16], &span_id);
    encoded.compact_b3[compact_id.len + 17 ..][0..2].* = .{ '-', decision };
    if (parent_span_id) |parent_id| {
        if (std.mem.allEqual(u8, &parent_id, 0)) return error.InvalidSpanIdentity;
        encoded.compact_b3[encoded.b3_len] = '-';
        encoded.compact_b3[encoded.b3_len + 1 ..][0..16].* = std.fmt.bytesToHex(parent_id, .lower);
        encoded.b3_len += 17;
    }
    encoded.traceparent[0..3].* = "00-".*;
    encoded.traceparent[3..35].* = trace_id;
    encoded.traceparent[35] = '-';
    encoded.traceparent[36..52].* = span_id;
    encoded.traceparent[52..55].* = .{ '-', '0', decision };
    return encoded;
}

pub const HeaderError = Allocator.Error || EncodeError || error{TooManyTraceHeaders};
pub const maximum_outbound_headers = 256;

/// Owns the generated fields and their descriptors, borrowing unrelated
/// caller header strings. A disabled overlay borrows the original slice.
pub const Outbound = struct {
    items: []const Header,
    allocator: Allocator,
    storage: ?*Encoded = null,

    pub fn deinit(outbound: *Outbound) void {
        if (outbound.storage) |storage| {
            outbound.allocator.free(outbound.items);
            outbound.allocator.destroy(storage);
        }
        outbound.* = undefined;
    }
};

pub fn overlay(allocator: Allocator, headers: []const Header, encoded: Encoded) HeaderError!Outbound {
    if (headers.len > maximum_outbound_headers) return error.TooManyTraceHeaders;
    var count: usize = 2;
    for (headers) |header| {
        if (!replaced(header.name)) count += 1;
    }
    if (count > maximum_outbound_headers) return error.TooManyTraceHeaders;
    const storage = try allocator.create(Encoded);
    errdefer allocator.destroy(storage);
    storage.* = encoded;
    const items = try allocator.alloc(Header, count);
    var offset: usize = 0;
    for (headers) |header| {
        if (replaced(header.name)) continue;
        items[offset] = header;
        offset += 1;
    }
    const generated = storage.headers();
    @memcpy(items[offset..], &generated);
    return .{ .items = items, .allocator = allocator, .storage = storage };
}

fn replaced(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "b3") or std.ascii.eqlIgnoreCase(name, "traceparent");
}

/// Local mode creates a span without injecting outbound fields or extracting
/// an inbound parent. Disabled mode skips HTTP instrumentation entirely.
pub const Policy = enum { propagated, local, disabled };
pub const Options = struct { policy: Policy = .propagated, name: ?[]const u8 = null };

pub fn beginClient(tracer: trace.Tracer, inherited: ?trace.Context, method: std.http.Method, options: Options) trace.Error!Exchange {
    return Exchange.begin(tracer, inherited, method, options, .client);
}

pub fn beginServer(tracer: trace.Tracer, inherited: ?trace.Context, method: std.http.Method, headers: []const Header, options: Options) trace.Error!Exchange {
    return beginServerRemote(tracer, inherited, method, if (options.policy == .propagated) fromHeaders(headers) else null, options);
}

pub fn beginServerRemote(tracer: trace.Tracer, inherited: ?trace.Context, method: std.http.Method, remote: ?Remote, options: Options) trace.Error!Exchange {
    const parent = if (options.policy == .propagated) remote else null;
    return Exchange.begin(tracer, if (parent) |selected| selected.context else inherited, method, options, .server);
}

/// A transport keeps this exchange at a stable address until its scope has
/// closed. Request headers, target URLs and body data are absent from spans.
pub const Exchange = struct {
    allocator: Allocator,
    kind: trace.Kind,
    policy: Policy,
    inherited: ?trace.Context,
    span: ?trace.Span,

    fn begin(tracer: trace.Tracer, inherited: ?trace.Context, method: std.http.Method, options: Options, kind: trace.Kind) trace.Error!Exchange {
        const method_name = @tagName(method);
        return .{
            .allocator = tracer.allocator,
            .kind = kind,
            .policy = options.policy,
            .inherited = inherited,
            .span = if (options.policy == .disabled) null else try tracer.begin(inherited, .{
                .name = options.name orelse method_name,
                .kind = kind,
                .attributes = &.{.{ .key = "http.request.method", .value = .{ .string = method_name } }},
            }),
        };
    }

    pub fn deinit(exchange: *Exchange) void {
        if (exchange.span) |*span| span.deinit();
        exchange.* = undefined;
    }

    pub fn current(exchange: *const Exchange) ?trace.Context {
        return if (exchange.span) |*span| span.current() else exchange.inherited;
    }

    pub fn bindScope(exchange: *Exchange, scope: *scope_api.Scope) anyerror!void {
        if (exchange.span) |*span| try span.bindScope(scope);
    }

    /// Call at the admitted transport hop. Local and disabled modes leave
    /// caller-provided headers inert and unchanged.
    pub fn outbound(exchange: *const Exchange, headers: []const Header) HeaderError!Outbound {
        if (exchange.policy != .propagated or exchange.kind != .client) return .{
            .items = headers,
            .allocator = exchange.allocator,
        };
        const span = if (exchange.span) |*span| span else return error.InvalidSpanIdentity;
        const parent = if (span.parent) |context| context.ids.span_id else null;
        return overlay(exchange.allocator, headers, try encode(span.current(), parent));
    }

    pub fn finish(exchange: *Exchange, exit: trace.Exit) trace.Error!trace.Offer {
        return if (exchange.span) |*span| span.end(exit) else .suppressed;
    }

    pub fn recordResponseStatus(exchange: *Exchange, status: std.http.Status) trace.Error!void {
        if (exchange.span) |*span| {
            _ = try span.attribute(.{ .key = "http.response.status_code", .value = .{ .integer = @backingInt(status) } });
        }
    }

    /// Reports native telemetry separately from the transport's response.
    pub fn response(exchange: *Exchange, status: std.http.Status) trace.Error!trace.Offer {
        const span = if (exchange.span) |*span| span else return .suppressed;
        const code = @backingInt(status);
        try exchange.recordResponseStatus(status);
        const client = exchange.kind == .client;
        if (code < (if (client) @as(u16, 400) else 500) or code >= 600) return span.end(.success);
        const label = "HTTP ".* ++ [_]u8{
            '0' + @as(u8, @intCast(code / 100)),
            '0' + @as(u8, @intCast(code / 10 % 10)),
            '0' + @as(u8, @intCast(code % 10)),
        };
        if (client) _ = try span.attribute(.{ .key = "error.type", .value = .{ .string = label[5..] } });
        return span.end(.{ .failure = &.{.{ .name = if (client) "HttpClientError" else "HttpServerError", .message = &label }} });
    }
};
