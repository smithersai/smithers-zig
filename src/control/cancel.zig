//! Durable cancel admission for a scoped Control operator over SQLite.
const std = @import("std");
const database = @import("../database.zig");
const engine_store = @import("../engine_store_sql.zig");
const journal = @import("../journal.zig");
const run_store = @import("../run_store.zig");
const rpc_json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Request = struct {
    run_id: []const u8,
    key: []const u8,
    reason: ?[]const u8,

    pub fn decode(payload: rpc_json.Json) error{InvalidPayload}!Request {
        const record = try rpc_json.object(payload);
        return .{
            .run_id = try rpc_json.field(record, "runId"),
            .key = try rpc_json.field(record, "idempotencyKey"),
            .reason = try rpc_json.optional(record, "reason"),
        };
    }
};

pub const Receipt = union(enum) {
    Accepted,
    Conflict,
    Terminal: run_store.RunStatus,

    pub fn encode(receipt: Receipt, arena: Allocator, request: Request) !rpc_json.Json {
        return switch (receipt) {
            .Accepted => protocol.objectFrom(arena, .{ ._tag = "Accepted", .receiptId = request.key, .runId = request.run_id }),
            .Conflict => protocol.objectFrom(arena, .{ ._tag = "Conflict", .message = "The idempotency key already belongs to a different cancel request" }),
            .Terminal => |status| protocol.objectFrom(arena, .{ ._tag = "Terminal", .runId = request.run_id, .status = status }),
        };
    }
};

pub const Result = union(enum) { receipt: Receipt, fail: protocol.ControlError };
pub const Error = Allocator.Error || Io.Cancelable;

pub const Port = struct {
    context: *const anyopaque,
    request: *const fn (*const anyopaque, Allocator, Io, protocol.Access, Request) Error!Result,
};

pub const Service = struct {
    history: *journal.SqliteStore,
    redactor: journal.Redactor,
    store: run_store.RunStore,

    pub fn port(service: *const Service) Port {
        return .{ .context = service, .request = invoke };
    }

    fn invoke(context: *const anyopaque, allocator: Allocator, io: Io, access: protocol.Access, input: Request) Error!Result {
        const service: *const Service = @ptrCast(@alignCast(context));
        return service.request(allocator, io, access, input);
    }

    pub fn initialize(service: Service) database.DatabaseError!void {
        const writer = service.history.writer;
        if (writer.client.dialect != .sqlite) return error.UnsupportedBackend;
        try writer.write(.{ .context = null, .run = initializeSchema });
    }

    pub fn request(service: Service, allocator: Allocator, io: Io, access: protocol.Access, input: Request) Error!Result {
        try io.checkCancel();
        const actor = access.principal.actor;
        if (!actor.valid() or (std.mem.eql(u8, actor.id, "loopback") and std.mem.eql(u8, actor.kind, "anonymous")))
            return .{ .fail = .{ .Unauthorized = {} } };
        if (!keyText(input.run_id)) return .{ .fail = .{ .InvalidInput = "runId: must be 1 to 1024 well-formed, NUL-free code units" } };
        if (!keyText(input.key)) return .{ .fail = .{ .InvalidInput = "cancel.idempotencyKey: must be 1 to 1024 well-formed characters" } };
        if (input.reason) |reason| {
            if (reason.len > 256 * 1024 or !std.unicode.utf8ValidateSlice(reason))
                return .{ .fail = .{ .InvalidInput = "cancel.reason: expected a bounded well-formed string" } };
        }
        if (std.mem.startsWith(u8, input.run_id, "plan:")) return missing(input);
        const writer = service.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only)
            return .{ .fail = .{ .Unavailable = "cancel" } };

        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const identity = try std.json.Stringify.valueAlloc(scratch, .{ "cancel", actor.id, actor.kind, input.key }, .{});
        const intent = try std.json.Stringify.valueAlloc(scratch, .{ .runId = input.run_id, .reason = input.reason }, .{ .emit_null_optional_fields = false });
        var operation: Operation = .{
            .allocator = allocator,
            .io = io,
            .service = service,
            .access = access,
            .input = input,
            .key = service.store.digest.hash(identity) catch return persistence(),
            .fingerprint = service.store.digest.hash(intent) catch return persistence(),
        };
        writer.write(.{ .context = &operation, .run = Operation.run }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            else => return persistence(),
        };
        return operation.result orelse persistence();
    }
};

pub fn initializeSchema(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute(
        "CREATE TABLE IF NOT EXISTS smithers_native_cancel_receipts (" ++
            "mutation_key BLOB PRIMARY KEY NOT NULL CHECK(length(mutation_key)=32), " ++
            "fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32))",
        &.{},
        null,
    );
}

const Operation = struct {
    allocator: Allocator,
    io: Io,
    service: Service,
    access: protocol.Access,
    input: Request,
    key: [32]u8,
    fingerprint: [32]u8,
    result: ?Result = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        operation.result = null;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        var runs = operation.service.store;
        runs.backend = backing.service();
        runs.io = operation.io;
        runs.allocator = operation.allocator;
        const id = operation.input.run_id;
        var current = runs.get(id) catch |err| switch (err) {
            error.NotFoundRow => {
                operation.result = missing(operation.input);
                return;
            },
            error.Canceled, error.OutOfMemory => |host| return host,
            else => return error.InvalidStatement,
        };
        defer current.deinit();
        const row = current.row();
        if (!operation.access.sees_all_runs) {
            const actor = operation.access.principal.actor;
            const scope: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
            const by = if (row.launch) |launch| launch.actor else null;
            if (!scope.admits(by)) {
                operation.result = missing(operation.input);
                return;
            }
        }

        var previous: Prior = .{};
        const key: database.Value = .{ .blob = &operation.key };
        _ = try tx.execute("SELECT fingerprint FROM smithers_native_cancel_receipts WHERE mutation_key=?1", &.{key}, .{ .context = &previous, .row = Prior.read });
        if (previous.fingerprint) |fingerprint| {
            if (!std.mem.eql(u8, &fingerprint, &operation.fingerprint)) {
                operation.result = .{ .receipt = .Conflict };
                return;
            }
        }

        const receipt: Receipt = receipt: {
            if (run_store.terminal(row.snapshot.status)) break :receipt .{ .Terminal = row.snapshot.status };
            const now = runs.clock.now_ms(runs.clock.context, operation.io);
            if (now < 0 or now > protocol.max_safe_integer) return error.InvalidStatement;
            const outcome = runs.requestCancel(id, now) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => |host| return host,
                else => return error.InvalidStatement,
            };
            switch (outcome) {
                .requested => if (previous.fingerprint == null) try operation.recordRequest(tx, now),
                .already_requested => {},
                .not_found => return error.InvalidStatement,
                .terminal => |status| break :receipt .{ .Terminal = status },
            }
            break :receipt .Accepted;
        };
        if (previous.fingerprint == null) {
            const inserted = try tx.execute("INSERT INTO smithers_native_cancel_receipts VALUES (?1, ?2)", &.{ key, .{ .blob = &operation.fingerprint } }, null);
            if (inserted != 1) return error.InvalidStatement;
        }
        operation.result = .{ .receipt = receipt };
    }

    fn recordRequest(operation: *const Operation, tx: *database.Transaction, now: i64) database.DatabaseError!void {
        var arena: std.heap.ArenaAllocator = .init(operation.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const principal = operation.access.principal;
        const payload = protocol.objectFrom(scratch, .{
            .runId = operation.input.run_id,
            .source = "control",
            .principal = .{ .id = principal.actor.id, .kind = principal.actor.kind, .stampedAt = now },
            .reason = operation.input.reason,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        const source: journal.Journal = .{
            .io = operation.io,
            .store = operation.service.history.service(),
            .digest = operation.service.store.digest,
            .redactor = operation.service.redactor,
        };
        const prepared = source.prepare(scratch, .{
            .run_id = operation.input.run_id,
            .source_id = "control",
            .event_type = "control.run.cancel-requested",
            .payload = payload,
        }) catch |err| return journalError(err);
        _ = operation.service.history.appendInTransaction(tx, prepared, .unfenced, source.fingerprint()) catch |err| return journalError(err);
    }
};

const Prior = struct {
    fingerprint: ?[32]u8 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const prior: *Prior = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (prior.fingerprint != null or fields.len != 1 or fields[0].value != .blob or fields[0].value.blob.len != 32)
            return error.InvalidStatement;
        prior.fingerprint = fields[0].value.blob[0..32].*;
    }
};

fn journalError(err: journal.JournalError) database.DatabaseError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.InvalidStatement,
    };
}

fn keyText(text: []const u8) bool {
    const units = rpc_json.utf16Length(text) orelse return false;
    return units != 0 and units <= 1024 and std.mem.indexOfScalar(u8, text, 0) == null;
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "cancel" } };
}

fn missing(request: Request) Result {
    return .{ .fail = .{ .RunNotFound = request.run_id } };
}
