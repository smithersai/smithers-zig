//! Scoped Control signal commands over the pinned SQLite inbox and journal.
const std = @import("std");
const canonical = @import("../canonical.zig");
const database = @import("../database.zig");
const engine_store = @import("../engine_store_sql.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const MutationIdentity = @import("mutation_identity.zig").Identity;
const sql = @import("mutation_sql.zig");
const protocol = @import("protocol.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;

pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { receipt: json.Json, fail: protocol.ControlError };

pub const DeliveryOutcome = enum { pending, delivered, no_match, unauthorized, terminal, missing, malformed };
pub const DeliveryError = Error || error{SignalDeliveryFailed};
pub const Delivery = struct {
    context: *const anyopaque,
    deliver: *const fn (*const anyopaque, Allocator, Io, []const u8) DeliveryError!DeliveryOutcome,
};

pub const Signal = struct {
    name: []const u8,
    payload: json.Json,

    fn decode(value: json.Json) error{InvalidPayload}!Signal {
        const fields = try json.object(value);
        return .{ .name = try json.field(fields, "name"), .payload = try json.require(fields, "payload") };
    }
};

pub const Input = struct {
    run_id: []const u8,
    key: []const u8,
    signal: Signal,

    pub fn decode(value: json.Json) error{InvalidPayload}!Input {
        const fields = try json.object(value);
        return .{
            .run_id = try json.field(fields, "runId"),
            .key = try json.field(fields, "idempotencyKey"),
            .signal = try Signal.decode(try json.require(fields, "signal")),
        };
    }
};

pub const Port = struct {
    context: *const anyopaque,
    submit: *const fn (*const anyopaque, Allocator, Io, protocol.Access, Input) Error!Result,
};

pub const SqliteService = struct {
    store: runs.RunStore,
    history: *journal.SqliteStore,
    redactor: journal.Redactor,
    delivery: ?Delivery = null,

    pub fn service(value: *const SqliteService) Port {
        return .{ .context = value, .submit = begin };
    }

    fn begin(context: *const anyopaque, arena: Allocator, io: Io, access: protocol.Access, input: Input) Error!Result {
        const value: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const actor = access.principal.actor;
        if (!actor.valid() or (std.mem.eql(u8, actor.id, "loopback") and std.mem.eql(u8, actor.kind, "anonymous")))
            return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.run_id, 1024) or !identifier(input.key, 1024) or
            !std.unicode.utf8ValidateSlice(input.signal.name) or input.signal.name.len > 4096)
            return .{ .fail = .{ .InvalidInput = "signal: expected a bounded run, name and idempotency key" } };
        if (std.mem.startsWith(u8, input.run_id, "plan:")) return .{ .fail = .{ .RunNotFound = input.run_id } };
        const writer = value.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "signal" } };
        const stamp = value.store.clock.now_ms(value.store.clock.context, io);
        if (stamp < 0 or stamp > protocol.max_safe_integer) return persistence();
        const signal = protocol.objectFrom(arena, input.signal) catch |err| return hostError(err);
        const bytes = try std.json.Stringify.valueAlloc(arena, signal, .{});
        if (bytes.len > sql.max_bytes) return .{ .fail = .{ .InvalidInput = "signal: payload exceeds the admission limit" } };
        const intent = protocol.objectFrom(arena, .{ .runId = input.run_id, .signal = signal, .idempotencyKey = input.key }) catch |err| return hostError(err);
        const identity = MutationIdentity.make(arena, value.store.digest, "signal", actor, input.key, intent) catch |err| return hostError(err);
        var op: Operation = .{
            .arena = arena,
            .io = io,
            .service = value,
            .input = input,
            .access = access,
            .stamp = stamp,
            .signal = bytes,
            .identity = identity,
        };
        writer.write(.{ .context = &op, .run = Operation.run }) catch |err| {
            if (err != error.RollbackFailed) if (op.refusal) |fault| return .{ .fail = fault };
            return hostError(err);
        };
        const result = op.result orelse return persistence();
        if (op.pending) if (value.delivery) |driver| {
            const outcome = driver.deliver(driver.context, arena, io, identity.key) catch |err| return hostError(err);
            switch (outcome) {
                .unauthorized => return .{ .fail = .{ .Unauthorized = {} } },
                .no_match => return .{ .fail = .{ .NoMatchingWait = .{ .runId = input.run_id, .waitName = input.signal.name } } },
                .missing, .malformed => return persistence(),
                .terminal, .delivered, .pending => {},
            }
        };
        return result;
    }
};

pub const State = enum { pending, delivered, rejected, terminal };
pub const Rejection = enum { unauthorized };

pub const Command = struct {
    sequence: u64,
    id: []const u8,
    run_id: []const u8,
    signal: Signal,
    principal: ?protocol.Principal,
    token: ?[]const u8,
    state: State,
    rejection: ?Rejection,
};

const selection = "SELECT seq,command_id,run_id,payload_json,principal_json,wait_token,state,rejection FROM control_signal_commands ";

/// The host borrows this port after admission has committed. A missing
/// principal in a legacy row carries no approval authority.
pub const Inbox = struct {
    writer: *database.DurableWriter,

    pub const Settlement = union(enum) { delivered: []const u8, no_match, unauthorized, terminal };
    pub const Page = struct { commands: []const Command, next: ?u64 };
    pub const PendingKey = struct { sequence: u64, id: []const u8 };

    /// Scans identities without decoding command bodies. A malformed body
    /// cannot prevent the driver from observing subsequent commands.
    pub fn pendingKeys(inbox: Inbox, arena: Allocator, after: u64, limit: usize) SqlError![]const PendingKey {
        if (after > protocol.max_safe_integer or limit == 0 or limit > 100) return error.InvalidStatement;
        var rows: Keys = .{ .arena = arena, .last = after, .limit = limit };
        try inbox.writer.query("SELECT seq,command_id FROM control_signal_commands WHERE state='pending' AND seq>?1 ORDER BY seq LIMIT ?2", &.{
            .{ .integer = @intCast(after) },
            .{ .integer = @intCast(limit) },
        }, .{ .context = &rows, .row = Keys.read });
        return rows.items.items;
    }

    pub fn read(inbox: Inbox, arena: Allocator, id: []const u8) SqlError!?Command {
        var rows: Single = .{ .arena = arena };
        try inbox.writer.query(selection ++ "WHERE command_id=?1", &.{.{ .text = id }}, .{
            .context = &rows,
            .row = Single.read,
        });
        return rows.command;
    }

    pub fn pending(inbox: Inbox, arena: Allocator, after: u64, limit: usize) SqlError!Page {
        if (after > protocol.max_safe_integer or limit == 0 or limit > 100) return error.InvalidStatement;
        var rows: Commands = .{ .arena = arena, .limit = limit, .last = after };
        try inbox.writer.query(selection ++ "WHERE state='pending' AND seq > ?1 ORDER BY seq LIMIT ?2", &.{
            .{ .integer = @intCast(after) },
            .{ .integer = @intCast(limit + 1) },
        }, .{ .context = &rows, .row = Commands.read });
        return .{ .commands = rows.items.items, .next = if (rows.more) rows.last else null };
    }

    /// An already bound command keeps its wait token, and another command
    /// cannot claim the same token.
    pub fn bind(inbox: Inbox, arena: Allocator, id: []const u8, token: []const u8) SqlError!?[]const u8 {
        if (!identifier(token, 4096)) return error.InvalidStatement;
        var change: Bind = .{ .arena = arena, .id = id, .token = token };
        try inbox.writer.write(.{ .context = &change, .run = Bind.run });
        return change.bound;
    }

    pub fn settle(inbox: Inbox, id: []const u8, change: Settlement) SqlError!bool {
        const token = switch (change) {
            .delivered => |value| value,
            else => null,
        };
        if (token) |value| if (!identifier(value, 4096)) return error.InvalidStatement;
        var operation: Settle = .{ .id = id, .change = change };
        try inbox.writer.write(.{ .context = &operation, .run = Settle.run });
        return operation.changed;
    }
};

const Bind = struct {
    arena: Allocator,
    id: []const u8,
    token: []const u8,
    bound: ?[]const u8 = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Bind = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.bound = try bindWait(tx, op.arena, op.id, op.token);
    }
};

pub fn bindWait(tx: *database.Transaction, arena: Allocator, id: []const u8, token: []const u8) SqlError!?[]const u8 {
    if (!identifier(token, 4096)) return error.InvalidStatement;
    _ = try tx.execute(
        "UPDATE control_signal_commands SET wait_token=?2 WHERE command_id=?1 AND wait_token IS NULL AND state='pending' " ++
            "AND NOT EXISTS(SELECT 1 FROM control_signal_commands WHERE wait_token=?2)",
        &.{ .{ .text = id }, .{ .text = token } },
        null,
    );
    const command = try readCommand(tx, arena, id) orelse return error.Schema;
    return command.token;
}

const Settle = struct {
    id: []const u8,
    change: Inbox.Settlement,
    changed: bool = false,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Settle = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.changed = try settleWait(tx, op.id, op.change);
    }
};

pub fn settleWait(tx: *database.Transaction, id: []const u8, change: Inbox.Settlement) SqlError!bool {
    const expected = switch (change) {
        .delivered => |value| value,
        else => null,
    };
    if (expected) |value| if (!identifier(value, 4096)) return error.InvalidStatement;
    const status: State = switch (change) {
        .delivered => .delivered,
        .terminal => .terminal,
        .no_match, .unauthorized => .rejected,
    };
    const count = try tx.execute(
        "UPDATE control_signal_commands SET state=?2,rejection=?3 WHERE command_id=?1 AND state='pending' " ++
            "AND (?4 IS NULL OR wait_token=?4)",
        &.{
            .{ .text = id },
            .{ .text = @tagName(status) },
            if (change == .unauthorized) .{ .text = "unauthorized" } else .null,
            if (expected) |token| .{ .text = token } else .null,
        },
        null,
    );
    if (count > 1) return error.Schema;
    return count == 1;
}

const Keys = struct {
    arena: Allocator,
    last: u64,
    limit: usize,
    items: std.ArrayList(Inbox.PendingKey) = .empty,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const rows: *Keys = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 2 or fields[0].value != .integer or rows.items.items.len == rows.limit) return error.Schema;
        const number = fields[0].value.integer;
        if (number < 1 or number > protocol.max_safe_integer or number <= rows.last) return error.Schema;
        const id = try text(fields[1].value);
        if (!identifier(id, 4096)) return error.Schema;
        rows.last = @intCast(number);
        try rows.items.append(rows.arena, .{ .sequence = rows.last, .id = try rows.arena.dupe(u8, id) });
    }
};

const Single = struct {
    arena: Allocator,
    command: ?Command = null,
    capture_malformed: bool = false,
    malformed: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const rows: *Single = @ptrCast(@alignCast(context orelse return error.Schema));
        if (rows.command != null or rows.malformed) return error.Schema;
        rows.command = parseCommand(rows.arena, fields) catch |err| {
            if (err != error.Schema or !rows.capture_malformed) return err;
            rows.malformed = true;
            return;
        };
    }
};

const Commands = struct {
    arena: Allocator,
    limit: usize,
    last: u64,
    items: std.ArrayList(Command) = .empty,
    more: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const rows: *Commands = @ptrCast(@alignCast(context orelse return error.Schema));
        if (rows.more) return error.Schema;
        if (rows.items.items.len == rows.limit) {
            rows.more = true;
            return;
        }
        const command = try parseCommand(rows.arena, fields);
        if (command.sequence <= rows.last or command.state != .pending) return error.Schema;
        rows.last = command.sequence;
        try rows.items.append(rows.arena, command);
    }
};

pub fn readCommand(tx: *database.Transaction, arena: Allocator, id: []const u8) SqlError!?Command {
    var rows: Single = .{ .arena = arena };
    _ = try tx.execute(selection ++ "WHERE command_id=?1", &.{.{ .text = id }}, .{ .context = &rows, .row = Single.read });
    return rows.command;
}

pub const Pick = union(enum) { command: Command, malformed, missing };

pub fn pickCommand(tx: *database.Transaction, arena: Allocator, id: []const u8) SqlError!Pick {
    var rows: Single = .{ .arena = arena, .capture_malformed = true };
    _ = try tx.execute(selection ++ "WHERE command_id=?1", &.{.{ .text = id }}, .{ .context = &rows, .row = Single.read });
    if (rows.malformed) return .malformed;
    return if (rows.command) |value| .{ .command = value } else .missing;
}

fn parseCommand(arena: Allocator, fields: []const database.Field) SqlError!Command {
    if (fields.len != 8 or fields[0].value != .integer or fields[0].value.integer < 1 or
        fields[0].value.integer > protocol.max_safe_integer) return error.Schema;
    const id = try text(fields[1].value);
    const run_id = try text(fields[2].value);
    if (!identifier(id, 4096) or !identifier(run_id, 1024)) return error.Schema;
    const state = std.meta.stringToEnum(State, try text(fields[6].value)) orelse return error.Schema;
    const rejection = if (fields[7].value == .null) null else std.meta.stringToEnum(Rejection, try text(fields[7].value)) orelse return error.Schema;
    if (rejection != null and state != .rejected) return error.Schema;
    const payload = try arena.dupe(u8, try text(fields[3].value));
    const token = if (fields[5].value == .null) null else try arena.dupe(u8, try text(fields[5].value));
    if (token) |value| if (!identifier(value, 4096)) return error.Schema;
    return .{
        .sequence = @intCast(fields[0].value.integer),
        .id = try arena.dupe(u8, id),
        .run_id = try arena.dupe(u8, run_id),
        .signal = Signal.decode(try sql.decode(arena, payload)) catch return error.Schema,
        .principal = if (fields[4].value == .null) null else try principal(arena, try text(fields[4].value)),
        .token = token,
        .state = state,
        .rejection = rejection,
    };
}

fn principal(arena: Allocator, source: []const u8) SqlError!protocol.Principal {
    const owned = try arena.dupe(u8, source);
    const fields = json.object(try sql.decode(arena, owned)) catch return error.Schema;
    const actor: protocol.Actor = .{ .id = json.field(fields, "id") catch return error.Schema, .kind = json.field(fields, "kind") catch return error.Schema };
    const stamp = json.natur(fields, "stampedAt") catch return error.Schema;
    if (!actor.valid()) return error.Schema;
    return .{ .actor = actor, .stamped_at = @intCast(stamp) };
}

fn text(value: database.Value) SqlError![]const u8 {
    if (value != .text or value.text.len > sql.max_bytes) return error.Schema;
    return value.text;
}

const Operation = struct {
    arena: Allocator,
    io: Io,
    service: *const SqliteService,
    input: Input,
    access: protocol.Access,
    stamp: i64,
    signal: []const u8,
    identity: MutationIdentity,
    pending: bool = false,
    refusal: ?protocol.ControlError = null,
    result: ?Result = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.pending = false;
        op.refusal = null;
        op.result = null;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        var store = op.service.store;
        store.allocator = op.arena;
        store.io = op.io;
        store.backend = backing.service();
        const id = op.input.run_id;
        var current = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => {
                op.result = .{ .fail = .{ .RunNotFound = id } };
                return;
            },
            else => return sql.sqlError(err),
        };
        defer current.deinit();
        const row = current.row();
        const actor = op.access.principal.actor;
        const launcher: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
        if (!op.access.sees_all_runs and !launcher.admits(if (row.launch) |launch| launch.actor else null)) {
            op.result = .{ .fail = .{ .RunNotFound = id } };
            return;
        }
        const terminal = switch (row.snapshot.status) {
            .completed, .failed, .cancelled => row.snapshot.status,
            else => null,
        };
        if (try sql.readTextRow(2, tx, op.arena, "SELECT fingerprint,receipt_json FROM control_mutations WHERE mutation_key=?1", op.identity.key)) |prior| {
            try op.replay(tx, prior, terminal);
            return;
        }
        if (terminal) |status| {
            const receipt = try op.terminalReceipt(status);
            try op.record(tx, receipt);
            op.result = .{ .receipt = receipt };
            return;
        }
        try op.admit(tx);
    }

    fn replay(op: *Operation, tx: *database.Transaction, prior: [2][]const u8, terminal: ?runs.RunStatus) SqlError!void {
        const arena = op.arena;
        if (!std.mem.eql(u8, prior[0], op.identity.fingerprint)) {
            const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{op.identity.key});
            op.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const held = json.object(try sql.decode(arena, prior[1])) catch return error.Schema;
        const tag = json.field(held, "_tag") catch return error.Schema;
        const id = json.field(held, "runId") catch return error.Schema;
        if (!std.mem.eql(u8, id, op.input.run_id)) return error.Schema;
        if (std.mem.eql(u8, tag, "Terminal")) {
            const status = terminal orelse return error.Schema;
            op.result = .{ .receipt = try op.terminalReceipt(status) };
            return;
        }
        if (!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) return error.Schema;
        const key = json.field(held, "receiptId") catch return error.Schema;
        if (!std.mem.eql(u8, key, op.input.key)) return error.Schema;
        const command = try readCommand(tx, arena, op.identity.key) orelse return error.Schema;
        if (!try op.same(command)) return error.Schema;
        op.pending = command.state == .pending;
        op.result = try op.outcome(command, "AlreadyApplied");
    }

    fn admit(op: *Operation, tx: *database.Transaction) SqlError!void {
        const arena = op.arena;
        const actor = op.access.principal.actor;
        const identity = try project(arena, .{ .id = actor.id, .kind = actor.kind, .stampedAt = op.stamp });
        const inserted = try tx.execute(
            "INSERT INTO control_signal_commands(command_id,run_id,payload_json,principal_json) VALUES (?1,?2,?3,?4) " ++
                "ON CONFLICT(command_id) DO NOTHING",
            &.{
                .{ .text = op.identity.key },
                .{ .text = op.input.run_id },
                .{ .text = op.signal },
                .{ .text = try std.json.Stringify.valueAlloc(arena, identity, .{}) },
            },
            null,
        );
        if (inserted > 1) return error.Schema;
        const command = try readCommand(tx, arena, op.identity.key) orelse return error.Schema;
        if (!try op.same(command)) {
            op.refusal = .{ .InvalidInput = "commandId: already used for a different signal request" };
            return error.Constraint;
        }
        const history: journal.Journal = .{
            .io = op.io,
            .store = op.service.history.service(),
            .digest = op.service.store.digest,
            .redactor = op.service.redactor,
        };
        const metadata = try project(arena, .{ .commandId = command.id, .runId = command.run_id, .name = command.signal.name });
        const event = history.prepare(arena, .{
            .run_id = command.run_id,
            .source_id = "control",
            .event_type = "control.signal.admitted",
            .payload = metadata,
        }) catch |err| return sql.sqlError(err);
        _ = op.service.history.appendInTransaction(tx, event, .unfenced, history.fingerprint()) catch |err| return sql.sqlError(err);
        try op.record(tx, try op.accepted("Accepted"));
        op.pending = command.state == .pending;
        op.result = try op.outcome(command, "Accepted");
    }

    fn same(op: *const Operation, command: Command) SqlError!bool {
        const signer = command.principal orelse return false;
        const actor = op.access.principal.actor;
        if (!std.mem.eql(u8, signer.actor.id, actor.id) or !std.mem.eql(u8, signer.actor.kind, actor.kind) or
            !std.mem.eql(u8, command.run_id, op.input.run_id) or !std.mem.eql(u8, command.signal.name, op.input.signal.name)) return false;
        const actual = canonical.serialize(op.arena, command.signal.payload) catch |err| return sql.sqlError(err);
        const supplied = canonical.serialize(op.arena, op.input.signal.payload) catch |err| return sql.sqlError(err);
        return std.mem.eql(u8, actual, supplied);
    }

    fn outcome(op: *const Operation, command: Command, tag: []const u8) SqlError!Result {
        if (command.state == .rejected) {
            if (command.rejection == .unauthorized) return .{ .fail = .{ .Unauthorized = {} } };
            return .{ .fail = .{ .NoMatchingWait = .{ .runId = command.run_id, .waitName = command.signal.name } } };
        }
        return .{ .receipt = try op.accepted(tag) };
    }

    fn accepted(op: *const Operation, tag: []const u8) SqlError!json.Json {
        return project(op.arena, .{ ._tag = tag, .runId = op.input.run_id, .receiptId = op.input.key });
    }

    fn terminalReceipt(op: *const Operation, status: runs.RunStatus) SqlError!json.Json {
        return project(op.arena, .{ ._tag = "Terminal", .runId = op.input.run_id, .status = status });
    }

    fn record(op: *const Operation, tx: *database.Transaction, receipt: json.Json) SqlError!void {
        const count = try tx.execute(
            "INSERT INTO control_mutations(mutation_key,fingerprint,receipt_json) VALUES(?1,?2,?3)",
            &.{
                .{ .text = op.identity.key },
                .{ .text = op.identity.fingerprint },
                .{ .text = try std.json.Stringify.valueAlloc(op.arena, receipt, .{}) },
            },
            null,
        );
        if (count != 1) return error.Constraint;
    }
};

fn identifier(value: []const u8, limit: usize) bool {
    const length = json.utf16Length(value) orelse return false;
    return length != 0 and length <= limit and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn project(arena: Allocator, value: anytype) SqlError!json.Json {
    return protocol.objectFrom(arena, value) catch |err| return sql.sqlError(err);
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "admit signal command" } };
}

fn hostError(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}
