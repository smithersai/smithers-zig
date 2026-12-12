//! Actor-attributed resume requests fenced by the native Control launch record.
const std = @import("std");
const database = @import("../database.zig");
const journal = @import("../journal.zig");
const cooperative = @import("cooperative_pause.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const MutationIdentity = @import("mutation_identity.zig").Identity;
const protocol = @import("protocol.zig");
const sql = @import("mutation_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;

pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { receipt: json.Json, fail: protocol.ControlError };

pub const Input = struct {
    id: []const u8,
    key: []const u8,
    reason: ?[]const u8 = null,
    allow_code_drift: ?bool = null,

    pub fn decode(value: json.Json) error{InvalidPayload}!Input {
        const fields = try json.object(value);
        const drift = fields.get("allowCodeDrift");
        if (drift != null and drift.? != .bool) return error.InvalidPayload;
        return .{
            .id = try json.field(fields, "runId"),
            .key = try json.field(fields, "idempotencyKey"),
            .reason = try json.optional(fields, "reason"),
            .allow_code_drift = if (drift) |setting| setting.bool else null,
        };
    }
};

pub const Port = struct {
    context: *const anyopaque,
    request: *const fn (*const anyopaque, Allocator, Io, protocol.Access, Input) Error!Result,
};

pub const Pins = struct {
    context: ?*anyopaque,
    /// Reads the executable registered for the flow without driving it.
    current: *const fn (?*anyopaque, Allocator, Io, []const u8) (Error || error{RegistryUnavailable})!?[]const u8,
};

pub const SqliteService = struct {
    history: *journal.SqliteStore,
    store: runs.RunStore,
    pins: Pins,
    redactor: journal.Redactor,

    pub fn service(value: *const SqliteService) Port {
        return .{ .context = value, .request = request };
    }

    fn request(context: *const anyopaque, arena: Allocator, io: Io, access: protocol.Access, input: Input) Error!Result {
        const value: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const actor = access.principal.actor;
        if (!actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.id) or !identifier(input.key)) return .{ .fail = .{ .InvalidInput = "resume: expected a bounded run id and key" } };
        if (input.reason) |reason| if (reason.len > 256 * 1024 or !std.unicode.utf8ValidateSlice(reason))
            return .{ .fail = .{ .InvalidInput = "resume.reason: expected a bounded well-formed string" } };
        if (std.mem.startsWith(u8, input.id, "plan:")) return .{ .fail = .{ .RunNotFound = input.id } };
        const writer = value.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "resume" } };
        const stamp = value.store.clock.now_ms(value.store.clock.context, io);
        if (stamp < 0 or stamp > protocol.max_safe_integer) return persistence();
        const intent = project(arena, .{
            .runId = input.id,
            .idempotencyKey = input.key,
            .reason = input.reason,
            .allowCodeDrift = input.allow_code_drift,
        }) catch |err| return hostError(err);
        const identity = MutationIdentity.make(arena, value.store.digest, "resume", actor, input.key, intent) catch |err| return hostError(err);
        var op: Operation = .{
            .arena = arena,
            .io = io,
            .service = value,
            .access = access,
            .input = input,
            .identity = identity,
            .stamp = stamp,
        };
        writer.write(.{ .context = &op, .run = Operation.run }) catch |err| return hostError(err);
        return op.result orelse persistence();
    }
};

const Operation = struct {
    arena: Allocator,
    io: Io,
    service: *const SqliteService,
    access: protocol.Access,
    input: Input,
    identity: MutationIdentity,
    stamp: i64,
    result: ?Result = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.result = null;
        const id = op.input.id;
        var observed = (try sql.scopedRun(tx, op.arena, op.io, op.service.store, op.access, id)) orelse {
            op.result = .{ .fail = .{ .RunNotFound = id } };
            return;
        };
        defer observed.deinit();
        const current = observed.row();
        if (runs.terminal(current.snapshot.status)) {
            op.result = .{ .receipt = try project(op.arena, .{ ._tag = "Terminal", .runId = id, .status = current.snapshot.status }) };
            return;
        }
        if (try sql.readTextRow(2, tx, op.arena, "SELECT fingerprint,receipt_json FROM control_mutations WHERE mutation_key=?1", op.identity.key)) |prior| {
            try op.replay(prior);
            return;
        }
        const launch = current.launch orelse {
            op.result = .{ .fail = .{ .ClaimLost = id } };
            return;
        };
        const kind = op.access.principal.actor.kind;
        const background = std.mem.eql(u8, kind, "monitor") or std.mem.eql(u8, kind, "anonymous");
        const released = if (current.waiting) |value| std.mem.eql(u8, value.reason, "released") else false;
        if (current.cancelRequestedAtMs != null or current.rewindAuditId != null or (background and released)) {
            op.result = .{ .fail = .{ .ClaimLost = id } };
            return;
        }
        if (launch.review) |review| if (review.executionDigest) |recorded| {
            if (!try op.checkPin(current, recorded)) return;
        };
        if (current.controlPaused) {
            if (background) {
                op.result = .{ .fail = .{ .ClaimLost = id } };
                return;
            }
            switch (try cooperative.set(tx, op.arena, op.io, op.service.store, &observed, false, op.stamp)) {
                .unsupported => {
                    op.result = .{ .fail = .{ .Unavailable = "resume native boundary" } };
                    return;
                },
                .raced => {
                    op.result = .{ .fail = .{ .ClaimLost = id } };
                    return;
                },
                .changed => {},
            }
        }
        try op.delegate(tx, current, background);
    }

    fn checkPin(op: *Operation, row: *const runs.RunRow, recorded: []const u8) SqlError!bool {
        const arena = op.arena;
        const flow = try sql.flowName(arena, row);
        const pins = op.service.pins;
        const current = pins.current(pins.context, arena, op.io, flow) catch |err| return sql.sqlError(err);
        if (current != null and std.mem.eql(u8, current.?, recorded)) return true;
        if (op.input.allow_code_drift == true) {
            op.result = .{ .fail = .{ .Unavailable = "resume code adoption" } };
            return false;
        }
        op.result = .{ .fail = .{ .CodeDrift = .{
            .runId = op.input.id,
            .flowId = flow,
            .recorded = try arena.dupe(u8, recorded),
            .current = if (current) |value| try arena.dupe(u8, value) else null,
        } } };
        return false;
    }

    fn delegate(op: *Operation, tx: *database.Transaction, row: *const runs.RunRow, background: bool) SqlError!void {
        const id = op.input.id;
        const clock = op.stamp;
        const serial = try sql.nextSequence(tx, "resume");
        const journal_sequence = try op.emit(tx, row);
        try sql.recordResume(tx, id, serial, clock, if (background) null else journal_sequence);
        const receipt = try project(op.arena, .{ ._tag = "Accepted", .runId = id, .receiptId = op.input.key });
        const count = try tx.execute("INSERT INTO control_mutations (mutation_key,fingerprint,receipt_json) VALUES(?1,?2,?3)", &.{
            .{ .text = op.identity.key },
            .{ .text = op.identity.fingerprint },
            .{ .text = try std.json.Stringify.valueAlloc(op.arena, receipt, .{}) },
        }, null);
        if (count != 1) return error.Constraint;
        op.result = .{ .receipt = receipt };
    }

    fn emit(op: *const Operation, tx: *database.Transaction, row: *const runs.RunRow) SqlError!journal.Seq {
        const history: journal.Journal = .{
            .io = op.io,
            .store = op.service.history.service(),
            .digest = op.service.store.digest,
            .redactor = op.service.redactor,
        };
        const status: protocol.Status = if (row.controlPaused) .accepted else switch (row.snapshot.status) {
            .pending => .accepted,
            .running => .running,
            .suspended => if (row.waiting != null and std.mem.eql(u8, row.waiting.?.reason, "approval")) .@"waiting-approval" else .parked,
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
        };
        const principal = op.access.principal.actor;
        const payload = try project(op.arena, .{
            .runId = row.runId,
            .status = status,
            .principal = .{ .id = principal.id, .kind = principal.kind, .stampedAt = op.stamp },
            .reason = op.input.reason,
        });
        const event = history.prepare(op.arena, .{
            .run_id = row.runId,
            .source_id = "control",
            .event_type = "control.run.resume",
            .payload = payload,
        }) catch |err| return sql.sqlError(err);
        const receipt = op.service.history.appendInTransaction(tx, event, .unfenced, history.fingerprint()) catch |err| return sql.sqlError(err);
        return switch (receipt) {
            .accepted => |value| value.seq,
            .duplicate => |value| if (value.status == .committed) value.seq else error.Constraint,
        };
    }

    fn replay(op: *Operation, previous: [2][]const u8) SqlError!void {
        const arena = op.arena;
        if (!std.mem.eql(u8, previous[0], op.identity.fingerprint)) {
            const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{op.identity.key});
            op.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const stored = json.object(try sql.decode(arena, previous[1])) catch return error.Schema;
        const tag = json.field(stored, "_tag") catch return error.Schema;
        const id = json.field(stored, "runId") catch return error.Schema;
        const key = json.field(stored, "receiptId") catch return error.Schema;
        if ((!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) or
            !std.mem.eql(u8, id, op.input.id) or !std.mem.eql(u8, key, op.input.key)) return error.Schema;
        op.result = .{ .receipt = try project(arena, .{ ._tag = "AlreadyApplied", .runId = id, .receiptId = key }) };
    }
};

pub const Delegation = struct { run_id: []const u8, sequence: u64, at_ms: u64, consent: ?u64 };

pub const Uptake = enum { resuming, unknown };

pub const Executor = struct {
    context: ?*anyopaque,
    /// After admission commits, takes up the exact outstanding sequence only.
    /// Returns resuming once the executor has durably taken responsibility.
    take: *const fn (?*anyopaque, Allocator, Io, []const u8, u64) (Error || error{PersistenceError})!Uptake,
};

pub const Inbox = struct {
    writer: *database.DurableWriter,

    /// Returns bounded requests for a trusted driver to check against current native run state.
    pub fn pending(inbox: Inbox, arena: Allocator, after: u64, limit: usize) SqlError![]const Delegation {
        if (after > protocol.max_safe_integer or limit == 0 or limit > 100) return error.InvalidStatement;
        var rows: List = .{ .arena = arena, .last = after, .limit = limit };
        try inbox.writer.query(
            "SELECT run_id,requested_seq,requested_at_ms,consent_seq FROM control_run_resumes WHERE requested_seq>?1 ORDER BY requested_seq LIMIT ?2",
            &.{ .{ .integer = @intCast(after) }, .{ .integer = @intCast(limit) } },
            .{ .context = &rows, .row = List.read },
        );
        return rows.items.items;
    }

    /// A driver acknowledges only the delegation it took up.
    pub fn clear(inbox: Inbox, id: []const u8, sequence: u64) SqlError!bool {
        if (sequence == 0 or sequence > protocol.max_safe_integer or !identifier(id)) return error.InvalidStatement;
        var op: Clear = .{ .id = id, .sequence = sequence };
        try inbox.writer.write(.{ .context = &op, .run = Clear.run });
        return op.cleared;
    }

    pub fn clearInTransaction(tx: *database.Transaction, id: []const u8, sequence: u64) SqlError!bool {
        if (sequence == 0 or sequence > protocol.max_safe_integer or !identifier(id)) return error.InvalidStatement;
        const count = try tx.execute("DELETE FROM control_run_resumes WHERE run_id=?1 AND requested_seq=?2", &.{
            .{ .text = id },
            .{ .integer = @intCast(sequence) },
        }, null);
        if (count > 1) return error.Schema;
        return count == 1;
    }

    /// A hosting executor may re-enter the writer. Run it after admission and
    /// preserve any newer delegation that arrives during uptake.
    pub fn offer(inbox: Inbox, arena: Allocator, io: Io, executor: Executor, id: []const u8, sequence: u64) (Error || error{PersistenceError})!Uptake {
        try io.checkCancel();
        if (sequence == 0 or sequence > protocol.max_safe_integer or !identifier(id)) return error.PersistenceError;
        const uptake = try executor.take(executor.context, arena, io, id, sequence);
        if (uptake == .resuming) {
            _ = inbox.clear(id, sequence) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return error.PersistenceError,
            };
        }
        return uptake;
    }
};

const List = struct {
    arena: Allocator,
    last: u64,
    limit: usize,
    items: std.ArrayList(Delegation) = .empty,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const rows: *List = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 4 or fields[0].value != .text or rows.items.items.len >= rows.limit) return error.Schema;
        const id = fields[0].value.text;
        const order = try integer(fields[1].value);
        if (order <= rows.last or !identifier(id)) return error.Schema;
        rows.last = order;
        try rows.items.append(rows.arena, .{
            .run_id = try rows.arena.dupe(u8, id),
            .sequence = order,
            .at_ms = try integer(fields[2].value),
            .consent = if (fields[3].value == .null) null else try integer(fields[3].value),
        });
    }
};

const Clear = struct {
    id: []const u8,
    sequence: u64,
    cleared: bool = false,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Clear = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.cleared = try Inbox.clearInTransaction(tx, op.id, op.sequence);
    }
};

fn identifier(value: []const u8) bool {
    const length = json.utf16Length(value) orelse return false;
    return length != 0 and length <= 1024 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn integer(value: database.Value) SqlError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > protocol.max_safe_integer) return error.Schema;
    return @intCast(value.integer);
}

fn project(arena: Allocator, value: anytype) SqlError!json.Json {
    return protocol.objectFrom(arena, value) catch |err| return sql.sqlError(err);
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "record a resume delegation" } };
}

fn hostError(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}
