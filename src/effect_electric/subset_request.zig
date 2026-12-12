//! Direct Electric subset requests and exact-demand scoped coalescing.
const std = @import("std");
const canonical = @import("../canonical.zig");
const bounded = @import("../bounded_json.zig");
const http = @import("http.zig");
const query = @import("query.zig");
const retry = @import("retry.zig");
const progressive = @import("progressive.zig");
const client = @import("client.zig");
const sqlite = @import("sqlite.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Text = []const u8;
const Json = std.json.Value;
const Sha = std.crypto.hash.sha2.Sha256;
pub const SemanticKey = [Sha.digest_length]u8;
const Key = SemanticKey;

pub const Error = sqlite.Error || http.Error || error{ Closed, RequestsActive, RequestLimit, InvalidDemand };
const max_argument = 16 * 1024;
const max_body = 64 * 1024 * 1024;
const max_shape_pairs = 64;
const max_parameters = 128;

pub const Shape = struct {
    /// The host owns the exact authorized origin and precompiled shape fields.
    /// For example, root bind variables are supplied as params[1], params[2].
    origin: Text,
    parameters: []const query.Pair,
    log: enum { full, changes_only } = .full,
};

pub const Param = struct {
    index: u16,
    value: union(enum) { string: Text, number: f64, bigint: i128 },
};

/// Precompiled TanStack/Electric demand. A host's expression and column
/// compiler remains responsible for the SQL text and its bind values.
pub const Demand = struct {
    where: ?Text = null,
    order_by: ?Text = null,
    parameters: []const Param = &.{},
    limit: ?u32 = null,
    offset: ?u32 = null,
    where_expr: ?Json = null,
    order_by_expr: ?Json = null,
    /// Optional exact-demand identity from a trusted structured compiler.
    /// Only the scheduler consumes it. Wire bytes retain the compiled SQL.
    semantic_key: ?SemanticKey = null,
};

pub const RequestState = struct {
    offset: Text = "-1",
    handle: ?Text = null,
    cursor: ?Text = null,
    expired_handle: ?Text = null,
    cache_buster: ?Text = null,

    fn from(position: ?client.Position) RequestState {
        const frontier = position orelse return .{};
        return .{ .offset = frontier.offset, .handle = frontier.handle, .cursor = frontier.cursor };
    }
};

/// Caller-owned sensitive URL. Release with wipeUrl.
pub fn url(allocator: Allocator, shape: Shape, state: RequestState, demand: Demand) Error![]u8 {
    var pairs = try rootPairs(allocator, shape, state);
    defer pairs.deinit(allocator);
    return encodeDemand(allocator, shape.origin, &pairs, demand);
}

/// POST keeps shape and resume parameters in the URL, and carries the
/// compiled subset in the separately authorized JSON body.
pub fn postUrl(allocator: Allocator, shape: Shape, state: RequestState) Error![]u8 {
    var pairs = try rootPairs(allocator, shape, state);
    defer pairs.deinit(allocator);
    if (state.cursor) |cursor| {
        if (!validToken(cursor)) return error.InvalidDemand;
        try pairs.append(allocator, .{ .key = "cursor", .value = cursor });
    }
    return encodeUrl(allocator, shape.origin, pairs.items);
}

fn rootPairs(allocator: Allocator, shape: Shape, state: RequestState) Error!std.ArrayList(query.Pair) {
    try validateShape(shape);
    if (!validToken(state.offset)) return error.InvalidDemand;
    for ([_]?Text{ state.handle, state.expired_handle, state.cache_buster }) |maybe| {
        if (maybe) |value| if (!validToken(value)) return error.InvalidDemand;
    }

    var pairs: std.ArrayList(query.Pair) = .empty;
    errdefer pairs.deinit(allocator);
    try pairs.appendSlice(allocator, shape.parameters);
    try pairs.append(allocator, .{ .key = "offset", .value = state.offset });
    try pairs.append(allocator, .{ .key = "log", .value = @tagName(shape.log) });
    if (state.handle) |value| try pairs.append(allocator, .{ .key = "handle", .value = value });
    if (state.expired_handle) |value| try pairs.append(allocator, .{ .key = "expired_handle", .value = value });
    if (state.cache_buster) |value| try pairs.append(allocator, .{ .key = "cache-buster", .value = value });
    return pairs;
}

pub fn wipeUrl(allocator: Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

pub fn validateShape(shape: Shape) Error!void {
    const origin = query.origin(shape.origin) catch return error.InvalidConfiguration;
    if (origin.len != shape.origin.len or origin.len > 4096 or shape.parameters.len > max_shape_pairs)
        return error.InvalidConfiguration;
    for (shape.parameters, 0..) |pair, index| {
        if (pair.key.len == 0 or pair.key.len > 256 or pair.value.len > max_argument or
            std.mem.startsWith(u8, pair.key, "subset__")) return error.InvalidConfiguration;
        for (pair.key) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "_.-[]", byte) == null)
                return error.InvalidConfiguration;
        }
        for ([_]Text{ "offset", "handle", "expired_handle", "cursor", "live", "live_sse", "experimental_live_sse", "cache-buster", "log", "smithers-cache-namespace" }) |reserved| {
            if (http.equal(reserved, pair.key)) return error.InvalidConfiguration;
        }
        for (shape.parameters[0..index]) |prior| if (http.equal(prior.key, pair.key)) return error.InvalidConfiguration;
    }
}

fn validToken(value: Text) bool {
    return value.len != 0 and value.len <= 4096 and http.validText(value);
}

const ExpressionOrder = enum { canonical, wire };

const EncodedDemand = struct {
    where: Text,
    params: []u8,
    where_expr: ?[]u8,
    order_expr: ?[]u8,

    fn init(allocator: Allocator, demand: Demand, order_: ExpressionOrder) Error!EncodedDemand {
        const where = demand.where orelse "true = true";
        if (where.len == 0 or where.len > max_argument or !std.unicode.utf8ValidateSlice(where) or
            std.mem.indexOfScalar(u8, where, 0) != null) return error.InvalidDemand;
        if (demand.order_by) |order| {
            if (order.len == 0 or order.len > max_argument or !std.unicode.utf8ValidateSlice(order) or
                std.mem.indexOfScalar(u8, order, 0) != null) return error.InvalidDemand;
        }
        if ((demand.where_expr != null and demand.where == null) or (demand.order_by_expr != null and demand.order_by == null))
            return error.InvalidDemand;
        const params = try encodeParams(allocator, demand.parameters);
        errdefer wipeUrl(allocator, params);
        const where_expr = if (demand.where_expr) |value| try expression(allocator, value, .object, order_) else null;
        errdefer if (where_expr) |bytes| wipeUrl(allocator, bytes);
        const order_expr = if (demand.order_by_expr) |value| try expression(allocator, value, .array, order_) else null;
        return .{ .where = where, .params = params, .where_expr = where_expr, .order_expr = order_expr };
    }

    fn deinit(self: EncodedDemand, allocator: Allocator) void {
        wipeUrl(allocator, self.params);
        if (self.where_expr) |bytes| wipeUrl(allocator, bytes);
        if (self.order_expr) |bytes| wipeUrl(allocator, bytes);
    }
};

fn encodeDemand(allocator: Allocator, origin: Text, pairs: *std.ArrayList(query.Pair), demand: Demand) Error![]u8 {
    const encoded = try EncodedDemand.init(allocator, demand, .canonical);
    defer encoded.deinit(allocator);
    try pairs.append(allocator, .{ .key = "subset__where", .value = encoded.where });
    try pairs.append(allocator, .{ .key = "subset__params", .value = encoded.params });
    if (demand.order_by) |order| try pairs.append(allocator, .{ .key = "subset__order_by", .value = order });
    if (encoded.where_expr) |bytes| try pairs.append(allocator, .{ .key = "subset__where_expr", .value = bytes });
    if (encoded.order_expr) |bytes| try pairs.append(allocator, .{ .key = "subset__order_by_expr", .value = bytes });
    var limit_bytes: [10]u8 = undefined;
    var offset_bytes: [10]u8 = undefined;
    if (demand.limit) |limit| {
        const value = std.fmt.bufPrint(&limit_bytes, "{d}", .{limit}) catch return error.InvalidDemand;
        try pairs.append(allocator, .{ .key = "subset__limit", .value = value });
    }
    if (demand.offset) |offset| {
        const value = std.fmt.bufPrint(&offset_bytes, "{d}", .{offset}) catch return error.InvalidDemand;
        try pairs.append(allocator, .{ .key = "subset__offset", .value = value });
    }
    return encodeUrl(allocator, origin, pairs.items);
}

fn encodeUrl(allocator: Allocator, origin: Text, pairs: []query.Pair) Error![]u8 {
    return query.url(allocator, origin, pairs) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidDemand,
    };
}

/// Caller-owned sensitive JSON, encoded in the Electric SDK's field order.
pub fn postBody(allocator: Allocator, demand: Demand) Error![]u8 {
    const encoded = try EncodedDemand.init(allocator, demand, .wire);
    defer encoded.deinit(allocator);
    var count: Io.Writer.Discarding = .init(&.{});
    writePost(&count.writer, demand, encoded) catch return error.InvalidDemand;
    const length = count.fullCount();
    if (length > http.max_subset_post_bytes) return error.InvalidDemand;
    const output = try allocator.alloc(u8, @intCast(length));
    errdefer wipeUrl(allocator, output);
    var writer: Io.Writer = .fixed(output);
    writePost(&writer, demand, encoded) catch return error.InvalidDemand;
    return output;
}

fn writePost(writer: *Io.Writer, demand: Demand, encoded: EncodedDemand) Io.Writer.Error!void {
    try writer.writeAll("{\"where\":");
    try std.json.Stringify.value(encoded.where, .{}, writer);
    if (encoded.where_expr) |bytes| {
        try writer.writeAll(",\"where_expr\":");
        try writer.writeAll(bytes);
    }
    try writer.writeAll(",\"params\":");
    try writer.writeAll(encoded.params);
    if (demand.limit) |limit| try writer.print(",\"limit\":{d}", .{limit});
    if (demand.offset) |offset| try writer.print(",\"offset\":{d}", .{offset});
    if (demand.order_by) |order| {
        try writer.writeAll(",\"order_by\":");
        try std.json.Stringify.value(order, .{}, writer);
    }
    if (encoded.order_expr) |bytes| {
        try writer.writeAll(",\"order_by_expr\":");
        try writer.writeAll(bytes);
    }
    try writer.writeByte('}');
}

fn expression(allocator: Allocator, value: Json, kind: std.meta.Tag(Json), order: ExpressionOrder) Error![]u8 {
    if (value != kind) return error.InvalidDemand;
    var checked = try bounded.admit(allocator, value, .{
        .max_bytes = max_argument,
        .max_depth = 32,
        .max_members = 4096,
        .max_total_members = 4096,
        .max_nodes = 4097,
    }, .{});
    defer checked.deinit();
    if (checked != .ok) return error.InvalidDemand;
    if (order == .wire) {
        const output = try allocator.alloc(u8, checked.ok.bytes);
        errdefer wipeUrl(allocator, output);
        var writer: Io.Writer = .fixed(output);
        bounded.writeAdmitted(&writer, checked.ok.value) catch return error.InvalidDemand;
        if (writer.buffered().len != output.len) return error.InvalidDemand;
        return output;
    }
    // Keep the canonical expression bytes used by existing subset GETs.
    const encoded = canonical.serialize(allocator, checked.ok.value) catch |err|
        return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidDemand;
    if (encoded.len > max_argument) {
        wipeUrl(allocator, encoded);
        return error.InvalidDemand;
    }
    return encoded;
}

fn encodeParams(allocator: Allocator, input: []const Param) Error![]u8 {
    if (input.len > max_parameters) return error.InvalidDemand;
    var params: [max_parameters]Param = undefined;
    @memcpy(params[0..input.len], input);
    std.mem.sort(Param, params[0..input.len], {}, struct {
        fn less(_: void, left: Param, right: Param) bool {
            return left.index < right.index;
        }
    }.less);
    var temporary: [max_argument]u8 = undefined;
    defer std.crypto.secureZero(u8, &temporary);
    var writer: Io.Writer = .fixed(&temporary);
    writer.writeByte('{') catch return error.InvalidDemand;
    var previous: u16 = 0;
    for (params[0..input.len]) |parameter| {
        if (parameter.index == 0 or parameter.index == previous) return error.InvalidDemand;
        if (previous != 0) writer.writeByte(',') catch return error.InvalidDemand;
        previous = parameter.index;
        writer.print("\"{d}\":", .{parameter.index}) catch return error.InvalidDemand;
        switch (parameter.value) {
            .string => |value| {
                if (value.len > max_argument or !std.unicode.utf8ValidateSlice(value)) return error.InvalidDemand;
                std.json.Stringify.value(value, .{}, &writer) catch return error.InvalidDemand;
            },
            .number => |value| canonical.writeNumber(&writer, value) catch return error.InvalidDemand,
            .bigint => |value| writer.print("\"{d}\"", .{value}) catch return error.InvalidDemand,
        }
    }
    writer.writeByte('}') catch return error.InvalidDemand;
    return allocator.dupe(u8, writer.buffered());
}

fn demandKey(allocator: Allocator, start: progressive.Start, demand: Demand, post: ?Text) Error!Key {
    if (post) |encoded| return keyFrom(start, demand, encoded);
    var normalized = demand;
    if (normalized.offset == 0) normalized.offset = null;
    var pairs: std.ArrayList(query.Pair) = .empty;
    defer pairs.deinit(allocator);
    const encoded = try encodeDemand(allocator, "", &pairs, normalized);
    defer wipeUrl(allocator, encoded);
    return keyFrom(start, normalized, encoded);
}

fn keyFrom(start: progressive.Start, demand: Demand, encoded: Text) Key {
    var h = Sha.init(.{});
    var number: [8]u8 = undefined;
    std.mem.writeInt(u64, &number, start.ticket.generation, .little);
    h.update(&number);
    std.mem.writeInt(u64, &number, start.ticket.schema_version, .little);
    h.update(&number);
    std.mem.writeInt(u64, &number, start.ticket.shape_id.len, .little);
    h.update(&number);
    h.update(start.ticket.shape_id);
    if (demand.semantic_key) |key| {
        h.update(&.{1});
        h.update(&key);
    } else {
        h.update(&.{0});
        h.update(encoded);
    }
    return h.finalResult();
}

pub const Store = struct {
    context: ?*const anyopaque,
    capture: *const fn (?*const anyopaque, Allocator, Io) Error!?progressive.Start,
    install: *const fn (?*const anyopaque, Io, progressive.Ticket, progressive.Subset) Error!progressive.SubsetReceipt,

    pub fn sqliteStore(store: *const sqlite.Store) Store {
        return .{ .context = store, .capture = captureSqlite, .install = installSqlite };
    }

    fn captureSqlite(context: ?*const anyopaque, allocator: Allocator, io: Io) Error!?progressive.Start {
        const store: *const sqlite.Store = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        return store.captureSubset(allocator, io);
    }

    fn installSqlite(context: ?*const anyopaque, io: Io, ticket: progressive.Ticket, subset: progressive.Subset) Error!progressive.SubsetReceipt {
        const store: *const sqlite.Store = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        return store.installSubset(io, ticket, subset);
    }
};

pub const Decode = struct {
    context: ?*const anyopaque = null,
    parse: *const fn (?*const anyopaque, Allocator, Io, Text, Text, usize, usize) Error!progressive.Subset,

    /// For already native JSON rows. A host can inject the Electric/Postgres
    /// column parser and row transformer through the same schema input.
    pub const native: Decode = .{ .parse = parseNative };

    fn parseNative(_: ?*const anyopaque, allocator: Allocator, _: Io, schema: Text, body: Text, maximum: usize, rows: usize) Error!progressive.Subset {
        var metadata = @import("../rpc/json.zig").parse(allocator, schema, .{ .max_frame = max_argument, .max_depth = 32 }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.UnreadableSubset;
        defer metadata.deinit();
        if (metadata.value != .object) return error.UnreadableSubset;
        return progressive.Subset.parse(allocator, body, maximum, rows);
    }
};

pub const Services = struct {
    transport: http.Transport,
    store: Store,
    decode: Decode = .native,
    clock: retry.Clock = .standard,
};

pub const Limits = struct {
    body_bytes: usize = 16 * 1024 * 1024,
    rows: usize = 100_000,
    attempts: u8 = 5,
    expired_attempts: u8 = 2,
    concurrent: usize = 16,
    callers: usize = 128,
    completed: usize = 256,
};

pub const Options = struct {
    request_id: Text,
    /// Use for a caller with independent cancellation ownership.
    independent: bool = false,
    refetch: bool = false,
};

pub const Method = enum { get, direct_post };

pub const Settings = struct {
    shape: Shape,
    authorization: ?http.Sensitive = null,
    known_schema: ?Text = null,
    initial_offset: Text = "-1",
    /// POST requires a trusted direct upstream and separate transport admission.
    method: Method = .get,
    policy: retry.Policy = .{},
    limits: Limits = .{},
};

pub const Outcome = struct { receipt: progressive.SubsetReceipt, shared: bool = false };
const Result = Error!progressive.SubsetReceipt;
const Flight = struct {
    key: Key,
    shareable: bool,
    result: ?Result = null,
    waiters: usize = 1,
    done: Io.Event = .unset,
};
const Completed = struct { key: Key, receipt: progressive.SubsetReceipt };
const Claim = union(enum) { owner: *Flight, wait: *Flight, cached: progressive.SubsetReceipt };

/// Keep borrowed shape/credential settings, the allocator and services alive
/// while the scope has callers. The allocator may be used by concurrent loads.
pub const Scheduler = struct {
    allocator: Allocator,
    io: Io,
    services: Services,
    settings: Settings,
    mutex: Io.Mutex = .init,
    flights: std.ArrayList(*Flight),
    completed: std.ArrayList(Completed),
    active: usize = 0,
    closed: bool = false,

    pub fn init(allocator: Allocator, io: Io, services: Services, settings: Settings) Error!Scheduler {
        try validateShape(settings.shape);
        if (!validToken(settings.initial_offset)) return error.InvalidConfiguration;
        const limits = settings.limits;
        if (limits.body_bytes == 0 or limits.body_bytes > max_body or limits.rows == 0 or limits.rows > 100_000 or
            limits.attempts == 0 or limits.attempts > 16 or limits.expired_attempts > limits.attempts or
            limits.concurrent == 0 or limits.concurrent > 64 or limits.callers < limits.concurrent or limits.callers > 1024 or
            limits.completed > 4096) return error.InvalidConfiguration;
        if (settings.known_schema) |schema| if (schema.len > max_argument or schema.len == 0) return error.InvalidConfiguration;
        var completed = try std.ArrayList(Completed).initCapacity(allocator, limits.completed);
        errdefer completed.deinit(allocator);
        const flights = try std.ArrayList(*Flight).initCapacity(allocator, limits.concurrent);
        return .{ .allocator = allocator, .io = io, .services = services, .settings = settings, .flights = flights, .completed = completed };
    }

    /// Closes admission and prevents further SQL publication. Owners leave
    /// through their injected I/O cancellation or the transport's deadlines.
    pub fn close(self: *Scheduler) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.closed = true;
        self.completed.clearRetainingCapacity();
    }

    pub fn deinit(self: *Scheduler) Error!void {
        self.close();
        self.mutex.lockUncancelable(self.io);
        const active = self.active;
        self.mutex.unlock(self.io);
        if (active != 0) return error.RequestsActive;
        self.flights.deinit(self.allocator);
        self.completed.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn load(self: *Scheduler, demand: Demand, options: Options) Error!Outcome {
        if (options.request_id.len == 0 or options.request_id.len > 256 or !http.validText(options.request_id))
            return error.InvalidDemand;
        try self.enter();
        defer self.leave();
        var work: std.heap.ArenaAllocator = .init(self.allocator);
        defer work.deinit();
        const allocator = work.allocator();
        const start = (try self.services.store.capture(self.services.store.context, allocator, self.io)) orelse
            return .{ .receipt = .established };
        const post = if (self.settings.method == .direct_post) try postBody(self.allocator, demand) else null;
        defer if (post) |bytes| wipeUrl(self.allocator, bytes);
        const key = try demandKey(self.allocator, start, demand, post);
        switch (try self.claim(key, options)) {
            .cached => |receipt| return .{ .receipt = (try self.recheck(allocator, start.ticket)) orelse receipt, .shared = true },
            .wait => |flight| {
                defer self.release(flight);
                try flight.done.wait(self.io);
                try self.io.checkCancel();
                const receipt = try self.flightResult(flight);
                return .{ .receipt = (try self.recheck(allocator, start.ticket)) orelse receipt, .shared = true };
            },
            .owner => |flight| {
                const result = self.fetch(allocator, start, demand, post, options.request_id);
                self.complete(flight, result);
                return .{ .receipt = try result };
            },
        }
    }

    fn enter(self: *Scheduler) Error!void {
        try self.io.checkCancel();
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.active == self.settings.limits.callers) return error.RequestLimit;
        self.active += 1;
    }

    fn leave(self: *Scheduler) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.active -= 1;
    }

    fn claim(self: *Scheduler, key: Key, options: Options) Error!Claim {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        if (!options.refetch) {
            for (self.completed.items) |item| {
                if (std.mem.eql(u8, &item.key, &key)) return .{ .cached = item.receipt };
            }
            if (!options.independent) {
                var reverse = std.mem.reverseIterator(self.flights.items);
                while (reverse.next()) |flight| {
                    if (flight.result != null or !flight.shareable or !std.mem.eql(u8, &flight.key, &key)) continue;
                    flight.waiters += 1;
                    return .{ .wait = flight };
                }
            }
        }
        if (self.flights.items.len == self.settings.limits.concurrent) return error.RequestLimit;
        const entry = try self.allocator.create(Flight);
        entry.* = .{ .key = key, .shareable = !options.independent };
        self.flights.appendAssumeCapacity(entry);
        return .{ .owner = entry };
    }

    fn flightResult(self: *Scheduler, flight: *const Flight) Result {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return flight.result orelse error.Closed;
    }

    fn complete(self: *Scheduler, flight: *Flight, result: Result) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        flight.result = result;
        if (result) |receipt| {
            if (!self.closed and receipt == .installed and self.settings.limits.completed != 0)
                self.remember(flight.key, receipt);
        } else |_| {}
        flight.done.set(self.io);
        self.releaseLocked(flight);
    }

    fn remember(self: *Scheduler, key: Key, receipt: progressive.SubsetReceipt) void {
        for (self.completed.items) |*item| {
            if (!std.mem.eql(u8, &item.key, &key)) continue;
            item.receipt = receipt;
            return;
        }
        if (self.completed.items.len == self.settings.limits.completed) _ = self.completed.orderedRemove(0);
        self.completed.appendAssumeCapacity(.{ .key = key, .receipt = receipt });
    }

    fn release(self: *Scheduler, flight: *Flight) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.releaseLocked(flight);
    }

    fn releaseLocked(self: *Scheduler, flight: *Flight) void {
        flight.waiters -= 1;
        if (flight.waiters != 0) return;
        for (self.flights.items, 0..) |other, index| {
            if (other != flight) continue;
            _ = self.flights.orderedRemove(index);
            self.allocator.destroy(flight);
            return;
        }
    }

    fn fetch(self: *Scheduler, allocator: Allocator, start: progressive.Start, demand: Demand, post: ?Text, request_id: Text) Result {
        var state = RequestState.from(start.frontier);
        if (start.frontier == null) state.offset = self.settings.initial_offset;
        const runtime = self.io;
        const clock = self.services.clock;
        var failures: usize = 0;
        var expired: usize = 0;
        while (true) {
            try runtime.checkCancel();
            try self.checkOpen();
            var scratch: std.heap.ArenaAllocator = .init(self.allocator);
            defer scratch.deinit();
            const memory = scratch.allocator();
            if (failures + expired != 0) {
                if (try self.recheck(memory, start.ticket)) |receipt| return receipt;
            }
            const target = if (post != null)
                try postUrl(self.allocator, self.settings.shape, state)
            else
                try url(self.allocator, self.settings.shape, state, demand);
            defer wipeUrl(self.allocator, target);
            const transport = self.services.transport;
            const answer = transport.send(transport.context, memory, runtime, .{
                .url = .{ .bytes = target },
                .authorization = self.settings.authorization,
                .request_id = request_id,
                .payload = if (post) |bytes| .{ .subset_post = .{ .bytes = bytes } } else .none,
            }) catch |err| switch (err) {
                error.RequestFailed => {
                    const delay = self.settings.policy.delay(failures, clock.random(clock.context, runtime), .{}) orelse return err;
                    failures += 1;
                    if (failures + expired >= self.settings.limits.attempts) return err;
                    try clock.sleep(clock.context, runtime, delay);
                    continue;
                },
                else => return err,
            };
            var body = answer.body;
            defer http.finish(body, runtime, .canceled);
            if (answer.status == 409) {
                expired += 1;
                if (expired > self.settings.limits.expired_attempts or failures + expired >= self.settings.limits.attempts)
                    return error.RequestFailed;
                if (state.handle) |previous| state.expired_handle = previous;
                if (http.header(answer.headers, "electric-handle")) |handle| {
                    if (!validToken(handle)) return error.UnreadableSubset;
                    state.handle = try allocator.dupe(u8, handle);
                }
                state.cache_buster = try cacheBuster(allocator, runtime, clock);
                continue;
            }
            if (retry.retryableStatus(answer.status)) {
                const hint = retry.retryAfter(http.header(answer.headers, "retry-after"), clock.now(clock.context, runtime));
                const delay = self.settings.policy.delay(failures, clock.random(clock.context, runtime), .{
                    .status = answer.status,
                    .retry_after_ms = hint,
                }) orelse return error.RequestFailed;
                failures += 1;
                if (failures + expired >= self.settings.limits.attempts) return error.RequestFailed;
                http.finish(body, runtime, .canceled);
                body = null;
                try clock.sleep(clock.context, runtime, delay);
                continue;
            }
            if (answer.status < 200 or answer.status >= 300) return error.RequestFailed;
            const schema = self.settings.known_schema orelse http.header(answer.headers, "electric-schema") orelse return error.UnreadableSubset;
            if (schema.len > max_argument or schema.len == 0) return error.UnreadableSubset;
            const owned_schema = try memory.dupe(u8, schema);
            const stream = body orelse return error.UnreadableSubset;
            body = null;
            const bytes = http.collect(memory, runtime, stream, self.settings.limits.body_bytes) catch |err| return switch (err) {
                error.BodyFailed => error.UnreadableSubset,
                else => err,
            };
            const decode = self.services.decode;
            const subset = try decode.parse(decode.context, memory, runtime, owned_schema, bytes, self.settings.limits.body_bytes, self.settings.limits.rows);
            return self.install(start.ticket, subset);
        }
    }

    fn recheck(self: *Scheduler, allocator: Allocator, ticket: progressive.Ticket) Error!?progressive.SubsetReceipt {
        try self.checkOpen();
        const store = self.services.store;
        const current = (try store.capture(store.context, allocator, self.io)) orelse return .established;
        if (ticket.generation != current.ticket.generation or ticket.schema_version != current.ticket.schema_version or
            !http.equal(ticket.shape_id, current.ticket.shape_id)) return .stale;
        return null;
    }

    fn checkOpen(self: *Scheduler) Error!void {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closed) return error.Closed;
    }

    fn install(self: *Scheduler, ticket: progressive.Ticket, subset: progressive.Subset) Error!progressive.SubsetReceipt {
        try self.io.checkCancel();
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closed) return error.Closed;
        const receipt = try self.services.store.install(self.services.store.context, self.io, ticket, subset);
        try self.io.checkCancel();
        return receipt;
    }
};

pub fn cacheBuster(allocator: Allocator, io: Io, clock: retry.Clock) Allocator.Error!Text {
    const random = clock.random(clock.context, io);
    const fraction = if (std.math.isFinite(random)) std.math.clamp(random, 0, 0.9999999999999999) else 0.5;
    var remainder = fraction;
    var suffix: [7]u8 = undefined;
    const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
    for (&suffix) |*digit| {
        remainder *= 36;
        const position: usize = @min(35, @as(usize, @intFromFloat(remainder)));
        digit.* = digits[position];
        remainder -= @floatFromInt(position);
    }
    return std.fmt.allocPrint(allocator, "{d}-{s}", .{ clock.now(clock.context, io), std.mem.trimEnd(u8, &suffix, "0") });
}
