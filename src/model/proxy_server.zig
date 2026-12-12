//! The host-owned ModelProxy admission, streaming and metering boundary.
const std = @import("std");
const failure = @import("failure.zig");
const faults = @import("../flow_fault.zig");
const gen_ai = @import("gen_ai_trace.zig");
const proxy = @import("proxy.zig");
const observation = @import("proxy_observation.zig");
const route = @import("route.zig");
const request = @import("request.zig");
const timing = @import("timing.zig");
const wire = @import("proxy_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = Allocator.Error || Io.Cancelable || error{ ModelProxyWrite, ModelProxyRandom, ModelProxyConcurrency };

pub const Refusal = struct {
    status: u16,
    message: []const u8,
    code: ?failure.ModelErrorCode = null,

    pub const tag = "flows/model/ModelProxyRefusal";

    pub fn init(status: u16, message: []const u8, code: ?failure.ModelErrorCode) error{InvalidModelProxyRefusal}!Refusal {
        if (status < 400 or status > 599) return error.InvalidModelProxyRefusal;
        return .{ .status = status, .message = message, .code = code };
    }

    pub fn modelErrorCode(refusal: Refusal, allocator: Allocator) Allocator.Error!failure.ModelErrorCode {
        if (refusal.code) |code| return code;
        return failure.classifyHttpStatus(allocator, refusal.status, null, "", .@"opaque");
    }

    /// Native fault records supply the pinned computed field explicitly.
    pub fn faultRecord(refusal: Refusal, arena: Allocator) Allocator.Error!Json {
        var fields: std.json.ObjectMap = .empty;
        try fields.put(arena, "_tag", .{ .string = tag });
        try fields.put(arena, "modelErrorCode", .{ .string = @tagName(try refusal.modelErrorCode(arena)) });
        return .{ .object = fields };
    }
};

pub fn registerFaults(registry: *faults.Registry) faults.Error!void {
    try registry.register(.{ .tag = Refusal.tag, .field = "modelErrorCode", .table = .{ .codes = &failure.fault_rows } });
}

pub const Admission = struct { requestId: []const u8, invocationId: []const u8, requestBytes: usize };
pub const Prepared = struct { request: Json, model: route.Model };
pub const Decision = union(enum) { accepted: Prepared, refused: Refusal };
pub const Outcome = enum { success, failed, interrupted };
pub const End = struct {
    requestId: []const u8,
    invocationId: []const u8,
    outcome: Outcome,
    modelId: []const u8,
    usage: route.Usage,
    produced: bool,
    errorCode: ?failure.ModelErrorCode = null,
    httpStatus: ?u16 = null,

    pub fn refusedCleanly(end: End) bool {
        if (end.outcome != .failed or end.produced) return false;
        if (end.errorCode == .rate_limited) return true;
        const status = end.httpStatus orelse return false;
        return status >= 400 and status < 500;
    }
};

pub fn producesOutput(event: route.ModelEvent) bool {
    return event != .usage and event != .retry;
}

pub const Incoming = struct {
    context: ?*anyopaque,
    method: std.http.Method,
    request_id: ?[]const u8 = null,
    trace_parent: ?observation.Context = null,
    content_length: ?u64 = null,
    read: *const fn (?*anyopaque, Io, []u8) (Io.Cancelable || error{ModelProxyRead})!usize,
};

pub const Head = struct { status: u16, headers: []const route.Header };
pub const Output = struct {
    context: ?*anyopaque,
    begin: *const fn (?*anyopaque, Io, Head) Error!void,
    /// A complete body record borrows the source through this call.
    write: *const fn (?*anyopaque, Io, []const u8) Error!void,
    /// May deliver a blank line immediately or offer it to a sliding slot.
    heartbeat: *const fn (?*anyopaque, Io) Error!void,
    finish: *const fn (?*anyopaque, Io) Error!void,
    /// Waits for the peer to stop sending. A clean EOF may be a half-close,
    /// so the body confirms departure with writes after this callback returns.
    wait_peer: ?*const fn (?*anyopaque, Io) Error!void = null,
};

pub const Options = struct {
    context: ?*anyopaque,
    prepare: *const fn (?*anyopaque, Allocator, Io, Json, Admission) anyerror!Decision,
    on_end: ?*const fn (?*anyopaque, Io, End) anyerror!void = null,
    max_body_bytes: usize = request.default_max_body_bytes,
    clock: timing.Clock = .realtime,
    ids: proxy.IdSource = .{},
    observations: ?observation.Services = null,
};

/// The host owns the request authority and chooses the entire provider call.
/// Once admitted and started, a call runs its meter once before its terminal
/// line. A client disconnect leaves the last metered usage available to it.
pub fn serve(options: Options, allocator: Allocator, io: Io, incoming: Incoming, output: Output) Error!u16 {
    const started = if (options.observations != null) options.clock.now(options.clock.context, io) else 0;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const identifier = if (incoming.request_id) |raw| wire.requestId(raw) else null;
    const minted = if (identifier == null) try mint(options.ids, io) else undefined;
    const request_id = if (identifier) |accepted| try scratch.dupe(u8, accepted) else &minted;
    const invocation_id = try mint(options.ids, io);
    var observed = observation.Call.begin(options.observations, .server, request_id, &invocation_id, incoming.trace_parent, options.clock, io, started);
    defer observed.finish(allocator);
    if (incoming.method != .POST) return reject(scratch, io, output, &observed, .invalid, .{
        .status = 405,
        .message = "Send a POST request.",
        .code = .invalid_request,
    });
    var body: std.ArrayList(u8) = .empty;
    if (incoming.content_length) |length| {
        if (length > options.max_body_bytes) return tooLarge(scratch, io, output, &observed, options.max_body_bytes);
    }
    var chunk: [8192]u8 = undefined;
    while (true) {
        const count = incoming.read(incoming.context, io, &chunk) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ModelProxyRead => return malformed(scratch, io, output, &observed),
        };
        if (count == 0) break;
        if (count > chunk.len) return malformed(scratch, io, output, &observed);
        if (count > options.max_body_bytes - body.items.len) return tooLarge(scratch, io, output, &observed, options.max_body_bytes);
        try body.appendSlice(scratch, chunk[0..count]);
    }
    observed.request_bytes = body.items.len;
    const decoded = request.read(scratch, body.items, options.max_body_bytes, .model) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.RequestTooLarge => return tooLarge(scratch, io, output, &observed, options.max_body_bytes),
        error.InvalidRequest => return malformed(scratch, io, output, &observed),
    };
    defer decoded.deinit();
    const admission: Admission = .{ .requestId = request_id, .invocationId = &invocation_id, .requestBytes = body.items.len };
    const decision = options.prepare(options.context, scratch, io, decoded.value, admission) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => return error.OutOfMemory,
        else => return hostFailed(scratch, io, output, &observed),
    };
    const prepared = switch (decision) {
        .accepted => |accepted| accepted,
        .refused => |refusal| return reject(scratch, io, output, &observed, .refused, refusal),
    };
    if (prepared.request != .object) return hostFailed(scratch, io, output, &observed);
    const model_id = prepared.request.object.get("modelId") orelse return hostFailed(scratch, io, output, &observed);
    if (model_id != .string) return hostFailed(scratch, io, output, &observed);
    if (options.observations != null) {
        observed.model_id = try scratch.dupe(u8, model_id.string);
        observed.provider = try scratch.dupe(u8, prepared.model.provider_name);
    }
    observed.status = 200;

    try output.begin(output.context, io, .{ .status = 200, .headers = &.{
        .{ .name = "content-type", .value = wire.content_type },
        .{ .name = "cache-control", .value = "no-store" },
        .{ .name = "x-content-type-options", .value = "nosniff" },
        .{ .name = wire.request_id_header, .value = request_id },
    } });
    var model_span = if (options.observations) |sink|
        gen_ai.Call.start(sink, io, options.clock, observed.context(), model_id.string, prepared.model.provider_name)
    else
        null;
    var stream: Stream = .{
        .allocator = allocator,
        .io = io,
        .output = output,
        .clock = options.clock,
        .observed = &observed,
        .model_span = if (model_span) |*span| span else null,
    };
    var ended: End = .{
        .requestId = request_id,
        .invocationId = &invocation_id,
        .modelId = model_id.string,
        .usage = .{},
        .outcome = .success,
        .produced = false,
    };
    const call = stream.invoke(scratch, prepared);
    ended.usage = observed.usage;
    ended.produced = observed.produced;
    var terminal: wire.Terminal = .end;
    var terminal_failure: failure.ModelError = undefined;
    var interrupted: ?Error = stream.disconnect;
    if (call) |result| {
        if (result) |err| {
            ended.outcome = .failed;
            ended.errorCode = err.code;
            ended.httpStatus = err.httpStatus;
            observed.error_tag = failure.ModelError.tag;
            terminal_failure = err;
            terminal = .{ .failure = .fromFailure(&terminal_failure) };
        }
    } else |err| switch (err) {
        error.Canceled => if (interrupted == null) {
            interrupted = error.Canceled;
        },
        else => {
            ended.outcome = .failed;
            ended.errorCode = .unknown;
            observed.error_tag = "defect";
            terminal = .{ .failure = .fromFailure(null) };
        },
    }
    if (interrupted != null) {
        ended.outcome = .interrupted;
        ended.errorCode = null;
        ended.httpStatus = null;
        observed.error_tag = null;
    }
    observed.outcome = switch (ended.outcome) {
        .success => .success,
        .failed => .failed,
        .interrupted => .interrupted,
    };
    observed.code = ended.errorCode;
    if (model_span) |*span| span.finish(observed.outcome.?, observed.code);
    if (options.on_end) |meter| {
        const previous = io.swapCancelProtection(.blocked);
        const metered = meter(options.context, io, ended);
        _ = io.swapCancelProtection(previous);
        metered catch {
            if (interrupted == null) {
                observed.outcome = .failed;
                observed.code = .unknown;
                observed.error_tag = "defect";
                terminal = .{ .failure = .fromFailure(null) };
            }
        };
    }
    if (interrupted) |err| return err;
    try io.checkCancel();
    var last: std.Io.Writer.Allocating = .init(allocator);
    defer last.deinit();
    wire.writeTerminal(allocator, &last.writer, terminal) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ModelProxyWrite,
    };
    try output.write(output.context, io, last.written());
    try output.finish(output.context, io);
    return 200;
}

const Stream = struct {
    allocator: Allocator,
    io: Io,
    output: Output,
    clock: timing.Clock,
    observed: *observation.Call,
    model_span: ?*gen_ai.Call,
    mutex: Io.Mutex = .init,
    latest: ?i64 = null,
    disconnect: ?Error = null,

    fn invoke(stream: *Stream, scratch: Allocator, prepared: Prepared) anyerror!?failure.ModelError {
        const wait = stream.output.wait_peer orelse return stream.runModel(scratch, prepared);
        const Result = union(enum) { call: anyerror!?failure.ModelError, peer: Error!void };
        var results: [2]Result = undefined;
        const io = stream.io;
        var select = Io.Select(Result).init(io, &results);
        defer select.cancelDiscard();
        select.concurrent(.peer, watchPeer, .{ stream, wait }) catch return error.ModelProxyConcurrency;
        select.concurrent(.call, runModel, .{ stream, scratch, prepared }) catch return error.ModelProxyConcurrency;
        return switch (try select.await()) {
            .call => |result| result,
            // Only the winning watcher interrupts the call. Canceling a
            // losing socket read may surface as a transport read failure.
            .peer => |result| if (result) |_| error.Canceled else |err| switch (err) {
                error.Canceled, error.ModelProxyWrite => error.Canceled,
                else => err,
            },
        };
    }

    fn runModel(stream: *Stream, scratch: Allocator, prepared: Prepared) anyerror!?failure.ModelError {
        return prepared.model.stream(prepared.model.context, scratch, stream.io, prepared.request, .{
            .context = stream,
            .receive = receive,
        }, .{ .context = stream, .beat = beat });
    }

    fn watchPeer(stream: *Stream, wait: *const fn (?*anyopaque, Io) Error!void) Error!void {
        const io = stream.io;
        try wait(stream.output.context, io);
        while (true) {
            try stream.heartbeat(io, .peer);
            try Io.sleep(io, .fromSeconds(1), .awake);
        }
    }

    fn heartbeatTime(stream: *const Stream) i64 {
        if (stream.output.wait_peer != null) return Io.Clock.awake.now(stream.io).toMilliseconds();
        return stream.clock.now(stream.clock.context, stream.io);
    }

    fn receive(pointer: ?*anyopaque, event: route.ModelEvent) anyerror!void {
        const stream: *Stream = @ptrCast(@alignCast(pointer.?));
        try stream.mutex.lock(stream.io);
        defer stream.mutex.unlock(stream.io);
        if (stream.disconnect) |err| return err;
        stream.latest = stream.heartbeatTime();
        stream.observed.event(event);
        if (stream.model_span) |span| span.event(stream.allocator, event);
        var line: std.Io.Writer.Allocating = .init(stream.allocator);
        defer line.deinit();
        try wire.writeEvent(stream.allocator, &line.writer, event);
        stream.output.write(stream.output.context, stream.io, line.written()) catch |err| {
            stream.disconnect = err;
            return err;
        };
    }

    fn beat(pointer: ?*anyopaque, io: Io) Io.Cancelable!void {
        const stream: *Stream = @ptrCast(@alignCast(pointer.?));
        stream.heartbeat(io, .model) catch return error.Canceled;
    }

    fn heartbeat(stream: *Stream, io: Io, source: enum { model, peer }) Error!void {
        try stream.mutex.lock(io);
        defer stream.mutex.unlock(io);
        if (stream.disconnect) |err| return err;
        try io.checkCancel();
        const time = stream.heartbeatTime();
        if (stream.latest) |previous| if (time -| previous < 1000) return;
        stream.latest = time;
        stream.output.heartbeat(stream.output.context, io) catch |err| {
            if (source == .model) stream.disconnect = err;
            return err;
        };
    }
};

fn mint(source: proxy.IdSource, io: Io) Error![32]u8 {
    return source.mint(io) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.ModelProxyRandom,
    };
}

fn hostFailed(allocator: Allocator, io: Io, output: Output, observed: *observation.Call) Error!u16 {
    observed.error_tag = "defect";
    return reject(allocator, io, output, observed, .failed, .{ .status = 500, .code = .unknown, .message = "The model host failed." });
}

fn malformed(allocator: Allocator, io: Io, output: Output, observed: *observation.Call) Error!u16 {
    return reject(allocator, io, output, observed, .invalid, .{ .status = 400, .code = .invalid_request, .message = "Send a JSON ModelRequest." });
}

fn tooLarge(allocator: Allocator, io: Io, output: Output, observed: *observation.Call, max_bytes: usize) Error!u16 {
    var buffer: [64]u8 = undefined;
    const message = std.fmt.bufPrint(&buffer, "Send at most {d} bytes.", .{max_bytes}) catch return error.ModelProxyWrite;
    return reject(allocator, io, output, observed, .invalid, .{ .status = 413, .code = .invalid_request, .message = message });
}

fn reject(allocator: Allocator, io: Io, output: Output, observed: *observation.Call, outcome: observation.Outcome, refusal: Refusal) Error!u16 {
    const admitted = Refusal.init(refusal.status, refusal.message, refusal.code) catch return hostFailed(allocator, io, output, observed);
    const code = try admitted.modelErrorCode(allocator);
    observed.status = admitted.status;
    observed.outcome = outcome;
    observed.code = code;
    const id = observed.request_id;
    const headers = [_]route.Header{
        .{ .name = "content-type", .value = "application/json" },
        .{ .name = "cache-control", .value = "no-store" },
        .{ .name = wire.request_id_header, .value = id },
        .{ .name = "allow", .value = "POST" },
    };
    var body: std.Io.Writer.Allocating = .init(allocator);
    defer body.deinit();
    wire.writeErrorBody(allocator, &body.writer, .{
        .code = code,
        .message = admitted.message,
        .requestId = id,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ModelProxyWrite,
    };
    try output.begin(output.context, io, .{ .status = admitted.status, .headers = headers[0..if (admitted.status == 405) 4 else 3] });
    try output.write(output.context, io, body.written());
    try output.finish(output.context, io);
    return admitted.status;
}

test {
    _ = @import("proxy_server_conformance.zig");
}
