//! One native Code Mode link whose entire workspace surface is mediated.
//! Durable tool-response replay is deliberately outside this receipt path.
const std = @import("std");
const canonical = @import("../canonical.zig");
const linux = @import("../codemode/linux.zig");
const runner = @import("../codemode/runner.zig");
const tools = @import("../codemode/catalog.zig");
const frames = @import("../codemode/wire.zig");
const mediation = @import("step_boundary_mediation.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Stamp = [64]u8;
const Dir = Io.Dir;
const base64 = std.base64.standard;

pub const Error = mediation.Error || runner.ScriptFailure || error{NonterminalCodeModeOutcome};

pub const Operation = enum { read, probe, list, write, remove };
pub const Capabilities = std.EnumSet(Operation);
pub const Authorization = struct {
    binding: mediation.Binding,
    script_digest: Stamp,
    capabilities: Capabilities,
};

/// The host authorizes each requested capability for this admitted action
/// and exact source digest. The guest cannot supply the authorization port.
pub const Authorizer = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Authorization) (Io.Cancelable || error{ ToolDenied, ApprovalRequired, AuthorizeUnavailable })!void,
};

pub const Options = struct {
    mediator: mediation.Options,
    capabilities: Capabilities,
    authorizer: Authorizer,
};

pub const OwnedSealed = struct {
    sealed: mediation.Sealed,
    session: *Session,

    pub fn deinit(owned: *OwnedSealed) void {
        owned.session.destroy();
        owned.* = undefined;
    }
};

/// The native Linux supervisor supplies the terminal proof. It returns a
/// parsed framed outcome only once the process exits successfully and the
/// pipes and child have been reaped. Its guest gets no workspace mount or
/// workspace handles. No generic Runner can enter this public entry point.
pub fn execute(
    allocator: Allocator,
    io: Io,
    sandbox: *const linux.Sandbox,
    options: Options,
    binding: mediation.Binding,
    script: runner.Script,
) Error!OwnedSealed {
    return executeLink(allocator, io, options, binding, script, sandbox.runnerService());
}

/// Runs the independent filesystem/SQL wire fixture without extending the
/// production terminal-authentication interface. A sandbox adds the real
/// native trusted-program smoke to the same fixture.
pub fn verify(writer: *@import("../database.zig").DurableWriter, private: Dir, sandbox: ?*const linux.Sandbox) !void {
    try @import("step_boundary_codemode_conformance.zig").verify(writer, private, sandbox, executeLink);
}

const max_bytes = 4 * 1024 * 1024;
const max_path_bytes = 4096;
const path_schema = "{\"additionalProperties\":false,\"properties\":{\"path\":{\"maxLength\":4096,\"type\":\"string\"}},\"required\":[\"path\"],\"type\":\"object\"}";
const write_schema = "{\"additionalProperties\":false,\"properties\":{\"bytesBase64\":{\"type\":\"string\"},\"path\":{\"maxLength\":4096,\"type\":\"string\"}},\"required\":[\"path\",\"bytesBase64\"],\"type\":\"object\"}";

const Session = struct {
    allocator: Allocator,
    outer: mediation.Exclusivity,
    state: enum { opening, executing, verified_terminal, frozen } = .opening,
    catalog: ?tools.Catalog = null,
    broker: ?*mediation.Broker = null,
    dispatch: ?Stamp = null,
    script: Stamp,
    next: u32 = 0,

    fn destroy(session: *Session) void {
        if (session.broker) |broker| broker.deinit();
        if (session.catalog) |*catalog| catalog.deinit();
        const allocator = session.allocator;
        allocator.destroy(session);
    }

    fn workspaceLease(
        context: ?*anyopaque,
        io: Io,
        dir: Dir,
        dispatch: Stamp,
        phase: mediation.Phase,
    ) (Io.Cancelable || error{MediationAuthorityLost})!void {
        const session: *Session = @ptrCast(@alignCast(context orelse return error.MediationAuthorityLost));
        switch (phase) {
            .opening => if (session.state != .opening) return error.MediationAuthorityLost,
            .operation => if (session.state != .executing) return error.MediationAuthorityLost,
            .frozen => if (session.state != .verified_terminal) return error.MediationAuthorityLost,
        }
        if (session.dispatch) |bound| {
            if (!same(&bound, &dispatch)) return error.MediationAuthorityLost;
        } else {
            if (phase != .opening) return error.MediationAuthorityLost;
            session.dispatch = dispatch;
        }
        try session.outer.check(session.outer.context, io, dir, dispatch, phase);
    }

    fn rpc(
        context: ?*anyopaque,
        arena: Allocator,
        io: Io,
        request: runner.Request,
    ) runner.ScriptFailure!Json {
        const session: *Session = @ptrCast(@alignCast(context orelse return error.ToolDenied));
        const dispatch = session.dispatch orelse return error.ToolDenied;
        if (session.state != .executing) return error.ToolDenied;
        if (request.ordinal != session.next or session.next == std.math.maxInt(u32)) return error.InvalidFrame;
        const catalog = if (session.catalog) |*active_catalog| active_catalog else return error.ToolDenied;
        const entry = catalog.lookup(request.name) orelse return error.ToolDenied;
        const response = try entry.invoke(entry.context, arena, io, request.payload, .{
            .chain = &dispatch,
            .key = .{ .link = 0, .scriptDigest = &session.script, .ordinal = request.ordinal, .entryDigest = entry.digest orelse return error.ToolDenied },
        });
        session.next += 1;
        return switch (response) {
            .value => |value| value,
            .failure => error.ToolFailed,
        };
    }

    fn declaration(session: *Session, operation: Operation) tools.Entry {
        return switch (operation) {
            .read => .{ .name = "workspace.read", .description = "Read an admitted workspace file as Base64, or null if missing.", .capabilities = &.{"workspace:read"}, .input_schema_json = path_schema, .context = session, .invoke = read },
            .probe => .{ .name = "workspace.probe", .description = "Check whether the admitted workspace path exists.", .capabilities = &.{"workspace:probe"}, .input_schema_json = path_schema, .context = session, .invoke = probe },
            .list => .{ .name = "workspace.list", .description = "List direct names in the admitted workspace directory.", .capabilities = &.{"workspace:list"}, .input_schema_json = path_schema, .context = session, .invoke = list },
            .write => .{ .name = "workspace.write", .description = "Write Base64 bytes to a regular file in the admitted workspace.", .capabilities = &.{"workspace:write"}, .input_schema_json = write_schema, .context = session, .invoke = write },
            .remove => .{ .name = "workspace.remove", .description = "Remove one regular file in the admitted workspace.", .capabilities = &.{"workspace:remove"}, .input_schema_json = path_schema, .context = session, .invoke = remove },
        };
    }
};

fn executeLink(
    allocator: Allocator,
    io: Io,
    options: Options,
    binding: mediation.Binding,
    script: runner.Script,
    supervisor: runner.Runner,
) Error!OwnedSealed {
    const hash = options.mediator.settlement.boundary_store.attempts.history.services.digest;
    if (script.text.len > frames.max_frame) return error.ResourceLimit;
    const text = try allocator.dupe(u8, script.text);
    defer allocator.free(text);
    const pinned = try runner.Script.make(hash, text);
    if (!same(&pinned.digest, &script.digest)) return error.InvalidOutcome;
    try io.checkCancel();
    try options.authorizer.check(options.authorizer.context, io, .{
        .binding = binding,
        .script_digest = pinned.digest,
        .capabilities = options.capabilities,
    });
    const session = try allocator.create(Session);
    session.* = .{ .allocator = allocator, .outer = options.mediator.exclusivity, .script = pinned.digest };
    errdefer session.destroy();

    var selected: [Capabilities.len]tools.Entry = undefined;
    var count: usize = 0;
    var capabilities = options.capabilities.iterator();
    while (capabilities.next()) |operation| {
        selected[count] = session.declaration(operation);
        count += 1;
    }
    session.catalog = tools.Catalog.make(allocator, hash, selected[0..count]) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ToolDenied,
    };

    var mediated = options.mediator;
    mediated.exclusivity = .{ .context = session, .check = Session.workspaceLease };
    const broker = try mediation.Broker.open(allocator, io, mediated, binding);
    session.broker = broker;
    session.state = .executing;
    var outcome = try supervisor.run(allocator, io, pinned, .{ .context = session, .call_fn = Session.rpc });
    defer outcome.deinit();
    const value = switch (outcome.value) {
        .done => |value| value,
        .to, .park => return error.NonterminalCodeModeOutcome,
    };
    try io.checkCancel();
    const bytes = canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidOutcome,
    };
    defer allocator.free(bytes);
    session.state = .verified_terminal;
    const sealed = try broker.seal(bytes);
    session.state = .frozen;
    return .{ .sealed = sealed, .session = session };
}

fn brokerFor(context: ?*anyopaque, slot: tools.CallSlot) runner.ScriptFailure!*mediation.Broker {
    const session: *Session = @ptrCast(@alignCast(context orelse return error.ToolDenied));
    const dispatch = session.dispatch orelse return error.ToolDenied;
    if (session.state != .executing or !same(&dispatch, slot.chain) or !same(&session.script, slot.key.scriptDigest) or
        slot.key.link != 0 or slot.key.ordinal != session.next) return error.ToolDenied;
    return session.broker orelse error.ToolDenied;
}

fn pathField(payload: Json, fields: usize) runner.ScriptFailure![]const u8 {
    if (payload != .object or payload.object.count() != fields) return error.InvalidFrame;
    const value = payload.object.get("path") orelse return error.InvalidFrame;
    if (value != .string or value.string.len > max_path_bytes) return error.InvalidFrame;
    return value.string;
}

fn read(context: ?*anyopaque, arena: Allocator, _: Io, payload: Json, slot: tools.CallSlot) runner.ScriptFailure!tools.Result {
    const broker = try brokerFor(context, slot);
    const path = try pathField(payload, 1);
    const bytes = broker.read(arena, path) catch |err| return toolError(err);
    if (bytes) |value| {
        defer arena.free(value);
        if (value.len > max_bytes) return error.ResourceLimit;
        const encoded = try arena.alloc(u8, base64.Encoder.calcSize(value.len));
        return .{ .value = .{ .string = base64.Encoder.encode(encoded, value) } };
    }
    return .{ .value = .null };
}

fn probe(context: ?*anyopaque, _: Allocator, _: Io, payload: Json, slot: tools.CallSlot) runner.ScriptFailure!tools.Result {
    const broker = try brokerFor(context, slot);
    const path = try pathField(payload, 1);
    const present = broker.probe(path) catch |err| return toolError(err);
    return .{ .value = .{ .bool = present } };
}

fn list(context: ?*anyopaque, arena: Allocator, _: Io, payload: Json, slot: tools.CallSlot) runner.ScriptFailure!tools.Result {
    const broker = try brokerFor(context, slot);
    const path = try pathField(payload, 1);
    const names = broker.list(arena, path) catch |err| return toolError(err);
    var items = try std.json.Array.initCapacity(arena, names.len);
    for (names) |name| items.appendAssumeCapacity(.{ .string = name });
    return .{ .value = .{ .array = items } };
}

fn write(context: ?*anyopaque, arena: Allocator, _: Io, payload: Json, slot: tools.CallSlot) runner.ScriptFailure!tools.Result {
    const broker = try brokerFor(context, slot);
    const path = try pathField(payload, 2);
    const field = payload.object.get("bytesBase64") orelse return error.InvalidFrame;
    if (field != .string) return error.InvalidFrame;
    if (field.string.len > base64.Encoder.calcSize(max_bytes)) return error.ResourceLimit;
    const length = base64.Decoder.calcSizeForSlice(field.string) catch return error.InvalidFrame;
    if (length > max_bytes) return error.ResourceLimit;
    const decoded = try arena.alloc(u8, length);
    defer arena.free(decoded);
    base64.Decoder.decode(decoded, field.string) catch return error.InvalidFrame;
    const canonical_input = try arena.alloc(u8, base64.Encoder.calcSize(length));
    defer arena.free(canonical_input);
    if (!same(field.string, base64.Encoder.encode(canonical_input, decoded))) return error.InvalidFrame;
    broker.write(path, decoded) catch |err| return toolError(err);
    return .{ .value = .null };
}

fn remove(context: ?*anyopaque, _: Allocator, _: Io, payload: Json, slot: tools.CallSlot) runner.ScriptFailure!tools.Result {
    const broker = try brokerFor(context, slot);
    const path = try pathField(payload, 1);
    broker.remove(path) catch |err| return toolError(err);
    return .{ .value = .null };
}

fn toolError(err: mediation.Error) runner.ScriptFailure {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.InvalidWorkspacePath, error.MediationClosed, error.MediationAuthorityLost => error.ToolDenied,
        error.MediationLimit, error.BoundaryLimit, error.TranscriptLimit, error.SnapshotLimit => error.ResourceLimit,
        else => error.ToolFailed,
    };
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
