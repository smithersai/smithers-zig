//! SQLite-backed eager Electric collections with transactional resume receipts.
const std = @import("std");
const db = @import("../database.zig");
const bounded = @import("../bounded_json.zig");
const json = @import("../rpc/json.zig");
const wire = @import("../effect_tanstack_db/sqlite_wire.zig");
const driver = @import("client.zig");
const batch = @import("batch.zig");
const http = @import("http.zig");
const tags = @import("membership.zig");
const progressive = @import("progressive.zig");
const tracker = @import("snapshot_tracker.zig");
const canonical = @import("../canonical.zig");
const evidence = @import("watch_evidence.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Json = batch.Json;
pub const Key = @import("../effect_tanstack_db/schema.zig").Key;
pub const TagLimits = tags.Limits;
pub const SchemaError = Allocator.Error || Io.Cancelable || error{InvalidRow};
pub const Error = db.DatabaseError || tags.Error || progressive.Error || tracker.Error || error{
    InvalidConfiguration,
    SchemaVersionMismatch,
    RevisionExhausted,
    InvalidRow,
    InvalidKey,
    InvalidBatch,
    MissingRow,
    ReceiptTooLarge,
    UnsupportedShape,
};

pub const Validation = enum { columns, row };
/// Schema callbacks may be reevaluated after a busy transaction.
pub const Schema = struct {
    context: ?*const anyopaque = null,
    /// Check the supplied columns or the complete installed row, without mutation.
    readonly: *const fn (?*const anyopaque, Allocator, Io, Json, Validation) SchemaError!void,
    /// Get the collection key from the message's columns and the installed row.
    key: *const fn (?*const anyopaque, Allocator, Io, Json) SchemaError!Key,
};

pub const Limits = struct {
    messages: usize = batch.max_messages,
    batch_bytes: usize = batch.default_body_bytes,
    key_bytes: usize = 4096,
    batch_key_bytes: usize = 1024 * 1024,
    row_bytes: usize = 1024 * 1024,
    collection_rows: usize = 100_000,
    collection_bytes: usize = 256 * 1024 * 1024,
    /// Explicitly admit the eager log’s tagged membership protocol.
    tagged: ?TagLimits = null,
    progressive: ?progressive.Limits = null,
    on_demand: ?tracker.Limits = null,
};

pub const Row = struct {
    /// Canonical TanStack scalar key, with the s: or n: prefix.
    key: []const u8,
    wire_key: []const u8,
    json: []const u8,
};

pub const Rows = struct {
    arena: *std.heap.ArenaAllocator,
    snapshot: driver.Snapshot,
    items: []const Row,

    pub fn deinit(rows: *Rows) void {
        http.release(rows.arena);
        rows.* = undefined;
    }
};

/// Borrows the writer, shape identity and schema. The host includes its data
/// and authorization scope in the identity. Use one DurableWriter per connection.
pub const Store = struct {
    writer: *db.DurableWriter,
    id: []const u8,
    schema_version: u32,
    schema: Schema,
    limits: Limits,

    pub fn init(writer: *db.DurableWriter, id: []const u8, schema_version: u32, schema: Schema, limits: Limits) Error!Store {
        if (writer.client.dialect != .sqlite or writer.client.read_only) return error.UnsupportedBackend;
        if (limits.tagged) |tagged| if (!tagged.valid()) return error.InvalidConfiguration;
        if (limits.on_demand) |snapshot_limits| {
            if (limits.progressive != null or !snapshot_limits.valid()) return error.InvalidConfiguration;
        }
        if (limits.progressive) |progress| {
            if (!progress.valid() or progress.state_bytes > limits.batch_bytes or progress.provisional_rows > limits.collection_rows)
                return error.InvalidConfiguration;
        }
        if (id.len == 0 or id.len > wire.max_id_bytes or !http.validText(id) or schema_version == 0 or
            limits.messages == 0 or limits.messages > batch.max_messages or
            limits.batch_bytes == 0 or limits.batch_bytes > 64 * 1024 * 1024 or
            limits.key_bytes < 2 or limits.key_bytes > 64 * 1024 or
            limits.batch_key_bytes < limits.key_bytes or limits.batch_key_bytes > limits.batch_bytes or
            limits.row_bytes == 0 or limits.row_bytes > limits.batch_bytes or
            limits.collection_rows == 0 or limits.collection_rows > 1_000_000 or
            limits.collection_bytes < limits.row_bytes or limits.collection_bytes > 1024 * 1024 * 1024)
            return error.InvalidConfiguration;
        return .{ .writer = writer, .id = id, .schema_version = schema_version, .schema = schema, .limits = limits };
    }

    /// Install the catalog, or atomically discard the older schema's rows and
    /// resume state. The revision survives reinitialization and schema upgrades.
    pub fn initialize(self: *const Store, io: Io) Error!void {
        var work = Work{ .store = self, .operation = .initialize };
        try work.run(io);
    }

    pub fn store(self: *const Store) driver.Store {
        return .{ .context = @constCast(self), .load = driverLoad, .commit = driverCommit };
    }

    /// Position strings live in the supplied allocator scope.
    pub fn snapshot(self: *const Store, allocator: Allocator, io: Io) Error!driver.Snapshot {
        var arena: std.heap.ArenaAllocator = .init(self.writer.allocator);
        defer arena.deinit();
        var work = Work{ .store = self, .operation = .{ .read = .{ .arena = &arena } } };
        try work.run(io);
        const current = work.operation.read.state;
        return .{ .revision = @intCast(current.revision), .position = try copyPosition(allocator, current.position) };
    }

    /// Enumerate a coherent, owned rows/cursor snapshot in encoded-key order.
    pub fn loadRows(self: *const Store, allocator: Allocator, io: Io) Error!Rows {
        const arena = try http.own(allocator);
        errdefer http.release(arena);
        var work = Work{ .store = self, .operation = .{ .read = .{ .arena = arena, .include_rows = true } } };
        try work.run(io);
        const result = work.operation.read;
        return .{
            .arena = arena,
            .snapshot = .{ .revision = @intCast(result.state.revision), .position = result.state.position },
            .items = result.rows.items,
        };
    }

    /// A stale revision or a displaced schema returns false before validating
    /// or applying the receipt. Success is observable only after COMMIT.
    pub fn commit(self: *const Store, io: Io, expected: u64, update: driver.Update) Error!bool {
        var work = Work{ .store = self, .operation = .{ .commit = .{ .expected = expected, .update = update } } };
        try work.run(io);
        return work.operation.commit.applied;
    }

    /// Evidence borrows this receipt, and becomes observable only when Work.run
    /// confirms its encompassing SQL commit. The next attempt starts empty.
    pub fn commitObserved(self: *const Store, io: Io, expected: u64, update: driver.Update, observed: *evidence.Window) Error!bool {
        var work = Work{ .store = self, .operation = .{ .commit = .{ .expected = expected, .update = update, .observed = observed } } };
        observed.clear();
        errdefer observed.clear();
        try work.run(io);
        return work.operation.commit.applied;
    }

    /// The current root fetch position. The installed snapshot may still be
    /// empty while this position advances with its durable buffered log.
    pub fn rootFrontier(self: *const Store, allocator: Allocator, io: Io) Error!driver.Snapshot {
        if (self.limits.progressive == null) return error.UnsupportedShape;
        var arena: std.heap.ArenaAllocator = .init(self.writer.allocator);
        defer arena.deinit();
        var work = Work{ .store = self, .operation = .{ .read = .{ .arena = &arena, .include_frontier = true } } };
        try work.run(io);
        const read = work.operation.read;
        return .{ .revision = @intCast(read.state.revision), .position = try copyPosition(allocator, read.frontier) };
    }

    pub fn beginSubset(self: *const Store, io: Io) Error!?progressive.Ticket {
        var arena: std.heap.ArenaAllocator = .init(self.writer.allocator);
        defer arena.deinit();
        const start = (try self.captureSubset(arena.allocator(), io)) orelse return null;
        return start.ticket;
    }

    /// Capture the root request position and provisional admission fence in
    /// one read transaction. Frontier fields live in the supplied allocator.
    pub fn captureSubset(self: *const Store, allocator: Allocator, io: Io) Error!?progressive.Start {
        if (self.limits.progressive == null) return error.UnsupportedShape;
        var arena: std.heap.ArenaAllocator = .init(self.writer.allocator);
        defer arena.deinit();
        var work = Work{ .store = self, .operation = .{ .ticket = .{ .arena = &arena } } };
        try work.run(io);
        var result = work.operation.ticket.result orelse return null;
        result.frontier = try copyPosition(allocator, result.frontier);
        return result;
    }

    /// The caller finishes the scoped fetch and decoding before entering the
    /// transaction. A superseded response is discarded before row validation.
    pub fn installSubset(self: *const Store, io: Io, ticket: progressive.Ticket, subset: progressive.Subset) Error!progressive.SubsetReceipt {
        if (self.limits.progressive == null) return error.UnsupportedShape;
        var work = Work{ .store = self, .operation = .{ .subset = .{ .ticket = ticket, .value = subset } } };
        try work.run(io);
        return work.operation.subset.result;
    }

    /// Buffer initial root replies in CAS order. The first up-to-date receipt
    /// installs the ordered log and its tags atomically and clears provisional rows.
    pub fn advanceRoot(self: *const Store, io: Io, expected: u64, receipt: @FieldType(driver.Update, "apply")) Error!progressive.RootReceipt {
        if (self.limits.progressive == null) return error.UnsupportedShape;
        var work = Work{ .store = self, .operation = .{ .advance = .{ .expected = expected, .receipt = receipt } } };
        try work.run(io);
        return work.operation.advance.result;
    }

    pub fn advanceObserved(self: *const Store, io: Io, expected: u64, receipt: @FieldType(driver.Update, "apply"), observed: *evidence.Window) Error!progressive.RootReceipt {
        if (self.limits.progressive == null) return error.UnsupportedShape;
        var work = Work{ .store = self, .operation = .{ .advance = .{ .expected = expected, .receipt = receipt, .observed = observed } } };
        observed.clear();
        errdefer observed.clear();
        try work.run(io);
        return work.operation.advance.result;
    }

    /// Borrow the generation and capture the independent root frontier and
    /// revision in the same read transaction.
    pub fn captureOnDemand(self: *const Store, allocator: Allocator, io: Io) Error!tracker.Anchor {
        if (self.limits.on_demand == null) return error.UnsupportedShape;
        var arena: std.heap.ArenaAllocator = .init(self.writer.allocator);
        defer arena.deinit();
        var work = Work{ .store = self, .operation = .{ .anchor = .{ .arena = &arena } } };
        try work.run(io);
        var anchor = work.operation.anchor.result;
        anchor.frontier = try copyPosition(allocator, anchor.frontier);
        return anchor;
    }

    pub fn replayOnDemand(self: *const Store, io: Io, ticket: progressive.Ticket, id: tracker.Digest) Error!?tracker.Receipt {
        if (self.limits.on_demand == null) return error.UnsupportedShape;
        var work = Work{ .store = self, .operation = .{ .replay = .{ .ticket = ticket, .id = id } } };
        try work.run(io);
        return work.operation.replay.result;
    }

    /// Publish rows, tags, snapshot leases and the idempotent receipt atomically.
    /// No response handle, offset or cursor enters this operation.
    pub fn injectOnDemand(self: *const Store, io: Io, anchor: tracker.Anchor, id: tracker.Digest, subset: progressive.Subset) Error!tracker.Outcome {
        if (self.limits.on_demand == null) return error.UnsupportedShape;
        var work = Work{ .store = self, .operation = .{ .inject = .{ .anchor = anchor, .id = id, .subset = subset } } };
        try work.run(io);
        return work.operation.inject.result;
    }

    fn driverLoad(context: ?*anyopaque, allocator: Allocator, io: Io) driver.Error!driver.Snapshot {
        const self: *const Store = @ptrCast(@alignCast(context orelse return error.SyncFailed));
        const snapshot_ = self.snapshot(allocator, io) catch |err| return driverError(err);
        if (self.limits.progressive != null and snapshot_.position == null) return error.SyncFailed;
        return snapshot_;
    }

    fn driverCommit(context: ?*anyopaque, io: Io, revision: u64, update: driver.Update) driver.Error!bool {
        const self: *const Store = @ptrCast(@alignCast(context orelse return error.SyncFailed));
        return self.commit(io, revision, update) catch |err| return driverError(err);
    }
};

fn driverError(err: Error) driver.Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |host| host,
        else => error.SyncFailed,
    };
}

const Read = struct {
    arena: *std.heap.ArenaAllocator,
    include_rows: bool = false,
    include_frontier: bool = false,
    frontier: ?driver.Position = null,
    state: State = undefined,
    rows: std.ArrayList(Row) = .empty,
};

const Commit = struct { expected: u64, update: driver.Update, applied: bool = false, observed: ?*evidence.Window = null };
const TicketWork = struct { arena: *std.heap.ArenaAllocator, result: ?progressive.Start = null };
const SubsetWork = struct {
    ticket: progressive.Ticket,
    value: progressive.Subset,
    result: progressive.SubsetReceipt = .stale,
};
const RootWork = struct { expected: u64, receipt: @FieldType(driver.Update, "apply"), result: progressive.RootReceipt = .stale, observed: ?*evidence.Window = null };

const AnchorWork = struct { arena: *std.heap.ArenaAllocator, result: tracker.Anchor = undefined };
const InjectWork = struct {
    anchor: tracker.Anchor,
    id: tracker.Digest,
    subset: progressive.Subset,
    result: tracker.Outcome = .stale,
};
const ReplayWork = struct { ticket: progressive.Ticket, id: tracker.Digest, result: ?tracker.Receipt = null };

const Work = struct {
    store: *const Store,
    operation: union(enum) {
        initialize,
        read: Read,
        commit: Commit,
        ticket: TicketWork,
        subset: SubsetWork,
        advance: RootWork,
        anchor: AnchorWork,
        inject: InjectWork,
        replay: ReplayWork,
    },
    failure: ?Error = null,

    fn run(work: *Work, io: Io) Error!void {
        try io.checkCancel();
        const writer = work.store.writer;
        if (writer.io.userdata != io.userdata or writer.io.vtable != io.vtable)
            return error.InvalidConfiguration;
        writer.write(.{ .context = work, .run = execute }) catch |err| {
            return if (err == error.RollbackFailed) err else work.failure orelse err;
        };
    }

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const work: *Work = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        work.failure = null;
        var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer scratch.deinit();
        const session: Session = .{ .shape = work.store, .tx = tx, .allocator = scratch.allocator() };
        work.perform(session) catch |err| switch (err) {
            error.InvalidConfiguration,
            error.SchemaVersionMismatch,
            error.RevisionExhausted,
            error.InvalidRow,
            error.InvalidKey,
            error.InvalidBatch,
            error.MissingRow,
            error.ReceiptTooLarge,
            error.UnsupportedShape,
            error.InvalidMembership,
            error.MembershipLimit,
            error.UnreadableSubset,
            error.InvalidProgressiveState,
            error.ProgressiveLimit,
            error.SubsetConflict,
            error.InvalidSnapshotEvidence,
            error.SnapshotLimit,
            error.SnapshotConflict,
            => {
                work.failure = err;
                return error.InvalidStatement;
            },
            else => |failure| return failure,
        };
    }

    fn perform(work: *Work, session: Session) Error!void {
        switch (work.operation) {
            .initialize => try session.initialize(),
            .read => |*read| {
                _ = read.arena.reset(.free_all);
                read.rows = .empty;
                read.state = (try session.current(read.arena.allocator())) orelse return error.Schema;
                if (read.state.version != session.shape.schema_version) return error.SchemaVersionMismatch;
                if (read.state.tagged and session.shape.limits.tagged == null) return error.UnsupportedShape;
                if (read.state.progress and session.shape.limits.progressive == null) return error.UnsupportedShape;
                if (read.state.demand and session.shape.limits.on_demand == null) return error.UnsupportedShape;
                read.frontier = read.state.position;
                if (read.state.position == null and read.state.progress and (read.include_rows or read.include_frontier)) {
                    const pending = try session.loadStaging(read.state, read.arena.allocator());
                    read.frontier = pending.frontier;
                    if (read.include_rows) try session.readProvisional(read, &pending);
                } else if (read.include_rows) try session.readRows(read);
            },
            .commit => |*attempt| {
                attempt.applied = false;
                if (attempt.observed) |window| window.clear();
                var current = (try session.current(session.allocator)) orelse return error.Schema;
                if (current.version != session.shape.schema_version or @as(u64, @intCast(current.revision)) != attempt.expected) return;
                try ensureRevision(current);
                switch (attempt.update) {
                    .reset => try session.reset(&current),
                    .apply => |receipt| {
                        if (current.position == null and (current.progress or session.shape.limits.progressive != null))
                            return error.UnsupportedShape;
                        try session.apply(&current, receipt, false, attempt.observed);
                    },
                }
                try session.publish(current, current.version);
                attempt.applied = true;
            },
            .ticket => |*read| {
                _ = read.arena.reset(.free_all);
                read.result = null;
                const current = (try session.current(session.allocator)) orelse return error.Schema;
                if (current.version != session.shape.schema_version) return error.SchemaVersionMismatch;
                if (current.position != null) return;
                const staging = try session.loadStaging(current, session.allocator);
                read.result = .{
                    .ticket = .{
                        .shape_id = session.shape.id,
                        .schema_version = current.version,
                        .generation = staging.generation,
                    },
                    .frontier = try copyPosition(read.arena.allocator(), staging.frontier),
                };
            },
            .subset => |*subset| {
                subset.result = .stale;
                const current = (try session.current(session.allocator)) orelse return error.Schema;
                if (current.version != subset.ticket.schema_version or current.version != session.shape.schema_version or
                    !http.equal(subset.ticket.shape_id, session.shape.id)) return;
                if (current.position != null) {
                    subset.result = .established;
                    return;
                }
                var staging = try session.loadStaging(current, session.allocator);
                if (subset.ticket.generation != staging.generation) return;
                subset.result = .{ .installed = try session.installProvisional(&staging, subset.value) };
            },
            .advance => |*advance| {
                advance.result = .stale;
                if (advance.observed) |window| window.clear();
                var current = (try session.current(session.allocator)) orelse return error.Schema;
                if (current.version != session.shape.schema_version or @as(u64, @intCast(current.revision)) != advance.expected) return;
                try ensureRevision(current);
                advance.result = try session.advanceRoot(&current, advance.receipt, advance.observed);
                try session.publish(current, current.version);
            },
            .anchor => |*read| {
                _ = read.arena.reset(.free_all);
                const current = (try session.current(session.allocator)) orelse return error.Schema;
                if (current.version != session.shape.schema_version) return error.SchemaVersionMismatch;
                const pending = try session.loadOnDemand(current);
                read.result = .{
                    .ticket = .{ .shape_id = session.shape.id, .schema_version = current.version, .generation = pending.generation },
                    .revision = @intCast(current.revision),
                    .frontier = try copyPosition(read.arena.allocator(), current.position),
                };
            },
            .replay => |*replay| {
                replay.result = null;
                const current = (try session.current(session.allocator)) orelse return error.Schema;
                if (!session.matchesTicket(current, replay.ticket)) return;
                const pending = try session.loadOnDemand(current);
                if (pending.generation != replay.ticket.generation) return;
                if (pending.find(replay.id)) |accepted| replay.result = accepted.receipt;
            },
            .inject => |*inject| {
                inject.result = .stale;
                var current = (try session.current(session.allocator)) orelse return error.Schema;
                if (!session.matchesTicket(current, inject.anchor.ticket)) return;
                inject.result = try session.injectOnDemand(&current, inject.*);
            },
        }
    }
};

const state_table =
    \\CREATE TABLE IF NOT EXISTS smithers_electric_shape (
    \\  id TEXT PRIMARY KEY NOT NULL,
    \\  schema_version INTEGER NOT NULL CHECK(schema_version > 0),
    \\  revision INTEGER NOT NULL CHECK(revision >= 0),
    \\  row_count INTEGER NOT NULL CHECK(row_count >= 0),
    \\  row_bytes INTEGER NOT NULL CHECK(row_bytes >= 0),
    \\  handle TEXT,
    \\  offset TEXT,
    \\  cursor TEXT,
    \\  CHECK((handle IS NULL AND offset IS NULL AND cursor IS NULL) OR
    \\        (handle IS NOT NULL AND offset IS NOT NULL))
    \\) WITHOUT ROWID
;
const row_table =
    \\CREATE TABLE IF NOT EXISTS smithers_electric_row (
    \\  shape_id TEXT NOT NULL,
    \\  row_key TEXT NOT NULL,
    \\  wire_key TEXT NOT NULL,
    \\  row_json TEXT NOT NULL,
    \\  PRIMARY KEY(shape_id,row_key),
    \\  UNIQUE(shape_id,wire_key)
    \\) WITHOUT ROWID
;

const tag_table =
    "CREATE TABLE IF NOT EXISTS smithers_electric_membership (shape_id TEXT PRIMARY KEY NOT NULL,state BLOB NOT NULL) WITHOUT ROWID";

const progressive_table =
    "CREATE TABLE IF NOT EXISTS smithers_electric_progressive (shape_id TEXT PRIMARY KEY NOT NULL,state BLOB NOT NULL) WITHOUT ROWID";

const snapshot_table =
    "CREATE TABLE IF NOT EXISTS smithers_electric_on_demand (shape_id TEXT PRIMARY KEY NOT NULL,state BLOB NOT NULL) WITHOUT ROWID";

const State = struct {
    demand: bool,
    progress: bool,
    tagged: bool,
    version: u32,
    revision: i64,
    rows: usize,
    bytes: usize,
    position: ?driver.Position,

    const ReadRow = struct {
        allocator: Allocator,
        found: ?State = null,

        fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const result: *ReadRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (result.found != null or fields.len != 10 or fields[0].value != .integer or fields[1].value != .integer or
                fields[2].value != .integer or fields[3].value != .integer or fields[1].value.integer < 0 or
                fields[7].value != .integer or (fields[7].value.integer != 0 and fields[7].value.integer != 1) or
                fields[8].value != .integer or (fields[8].value.integer != 0 and fields[8].value.integer != 1) or
                fields[9].value != .integer or (fields[9].value.integer != 0 and fields[9].value.integer != 1))
                return error.Schema;
            var state: State = .{
                .demand = fields[9].value.integer == 1,
                .progress = fields[8].value.integer == 1,
                .tagged = fields[7].value.integer == 1,
                .version = std.math.cast(u32, fields[0].value.integer) orelse return error.Schema,
                .revision = fields[1].value.integer,
                .rows = std.math.cast(usize, fields[2].value.integer) orelse return error.Schema,
                .bytes = std.math.cast(usize, fields[3].value.integer) orelse return error.Schema,
                .position = null,
            };
            if (state.version == 0 or (state.progress and state.demand)) return error.Schema;
            if (fields[4].value != .null) {
                if (state.progress) return error.Schema;
                if (fields[4].value != .text or fields[5].value != .text) return error.Schema;
                state.position = .{
                    .handle = fields[4].value.text,
                    .offset = fields[5].value.text,
                    .cursor = switch (fields[6].value) {
                        .null => null,
                        .text => |text| text,
                        else => return error.Schema,
                    },
                };
                if (!validPosition(state.position.?)) return error.Schema;
                state.position = try copyPosition(result.allocator, state.position);
            } else if (fields[5].value != .null or fields[6].value != .null or (!state.demand and (state.rows != 0 or state.bytes != 0 or state.tagged))) {
                return error.Schema;
            }
            result.found = state;
        }
    };
};

const Session = struct {
    shape: *const Store,
    tx: *db.Transaction,
    allocator: Allocator,

    fn initialize(session: Session) Error!void {
        _ = try session.tx.execute(state_table, &.{}, null);
        _ = try session.tx.execute(row_table, &.{}, null);
        _ = try session.tx.execute(tag_table, &.{}, null);
        _ = try session.tx.execute(progressive_table, &.{}, null);
        _ = try session.tx.execute(snapshot_table, &.{}, null);
        var state = (try session.current(session.allocator)) orelse {
            _ = try session.tx.execute(
                "INSERT INTO smithers_electric_shape(id,schema_version,revision,row_count,row_bytes) VALUES(?,?,0,0,0)",
                &.{ session.id(), .{ .integer = session.shape.schema_version } },
                null,
            );
            return;
        };
        if (state.version > session.shape.schema_version) return error.SchemaVersionMismatch;
        if (state.version == session.shape.schema_version) return;
        try ensureRevision(state);
        try session.reset(&state);
        try session.publish(state, session.shape.schema_version);
    }

    fn current(session: Session, allocator: Allocator) Error!?State {
        var result: State.ReadRow = .{ .allocator = allocator };
        _ = try session.tx.execute(
            "SELECT schema_version,revision,row_count,row_bytes,handle,offset,cursor, " ++
                "EXISTS(SELECT 1 FROM smithers_electric_membership WHERE shape_id=s.id), " ++
                "EXISTS(SELECT 1 FROM smithers_electric_progressive WHERE shape_id=s.id), " ++
                "EXISTS(SELECT 1 FROM smithers_electric_on_demand WHERE shape_id=s.id) FROM smithers_electric_shape s WHERE id=?",
            &.{session.id()},
            .{ .context = &result, .row = State.ReadRow.accept },
        );
        return result.found;
    }

    fn reset(session: Session, state: *State) Error!void {
        const rows = try session.tx.execute("DELETE FROM smithers_electric_row WHERE shape_id=?", &.{session.id()}, null);
        if (rows != state.rows) return error.Schema;
        if (state.tagged) {
            const removed = try session.tx.execute("DELETE FROM smithers_electric_membership WHERE shape_id=?", &.{session.id()}, null);
            if (removed != 1) return error.Schema;
        }
        try session.removeStaging(state);
        if (state.demand) {
            const removed = try session.tx.execute("DELETE FROM smithers_electric_on_demand WHERE shape_id=?", &.{session.id()}, null);
            if (removed != 1) return error.Schema;
        }
        state.demand = false;
        state.tagged = false;
        state.rows = 0;
        state.bytes = 0;
        state.position = null;
    }

    fn publish(session: Session, state: State, version: u32) Error!void {
        const position = state.position;
        const rows = try session.tx.execute(
            "UPDATE smithers_electric_shape SET schema_version=?,revision=?,row_count=?,row_bytes=?,handle=?,offset=?,cursor=? " ++
                "WHERE id=? AND schema_version=? AND revision=?",
            &.{
                .{ .integer = version },
                .{ .integer = state.revision + 1 },
                .{ .integer = @intCast(state.rows) },
                .{ .integer = @intCast(state.bytes) },
                optionalText(if (position) |pos| pos.handle else null),
                optionalText(if (position) |pos| pos.offset else null),
                optionalText(if (position) |pos| pos.cursor else null),
                session.id(),
                .{ .integer = state.version },
                .{ .integer = state.revision },
            },
            null,
        );
        if (rows != 1) return error.Schema;
    }

    fn apply(session: Session, state: *State, receipt: @FieldType(driver.Update, "apply"), implicit_up_to_date: bool, observed_changes: ?*evidence.Window) Error!void {
        const limits = session.shape.limits;
        if (receipt.messages.len > limits.messages or state.rows > limits.collection_rows or state.bytes > limits.collection_bytes)
            return error.ReceiptTooLarge;
        if (!validPosition(receipt.position) or receipt.info.must_refetch or receipt.first != (state.position == null))
            return error.InvalidBatch;

        if (state.demand and session.shape.limits.on_demand == null) return error.UnsupportedShape;
        var snapshot = if (session.shape.limits.on_demand != null) try session.loadOnDemand(state.*) else null;
        var membership = try session.loadMembership(state.*);
        var observed: batch.Info = .{};
        var bytes = limits.batch_bytes;
        var key_bytes = limits.batch_key_bytes;
        for (receipt.messages) |message| {
            try session.tx.writer.io.checkCancel();
            var row_arena: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
            defer row_arena.deinit();
            const memory = row_arena.allocator();
            var admitted = try bounded.admit(memory, message, bound(bytes), .{});
            defer admitted.deinit();
            if (admitted != .ok) return switch (admitted.refused.code) {
                .bytes, .nodes, .depth, .members, .array_length => error.ReceiptTooLarge,
                else => error.InvalidBatch,
            };
            bytes -= admitted.ok.bytes;
            const value = admitted.ok.value;
            const before = observed.changes;
            batch.inspect(&observed, value) catch return error.InvalidBatch;
            const headers = batch.field(value, "headers").?;
            if (observed.must_refetch or observed.subset_end) return error.UnsupportedShape;
            if (snapshot) |*pending| {
                const wire_key = if (observed.changes != before) try session.readWireKey(value) else null;
                if (try pending.observe(headers, wire_key)) continue;
            }
            if (batch.field(headers, "event") != null) {
                if (observed.changes != before or batch.field(headers, "control") != null) return error.InvalidBatch;
                const model = if (membership) |*state_| state_ else return error.UnsupportedShape;
                const removed = try model.move(memory, headers);
                for (removed) |key| {
                    var size: RowSize = .{};
                    _ = try session.tx.execute(
                        "SELECT length(CAST(wire_key AS BLOB))+length(CAST(row_json AS BLOB)) FROM smithers_electric_row WHERE shape_id=? AND row_key=?",
                        &.{ session.id(), .{ .text = key } },
                        .{ .context = &size, .row = RowSize.accept },
                    );
                    const row_bytes = std.math.add(usize, size.bytes orelse return error.Schema, key.len) catch return error.Schema;
                    try session.deleteRow(state, key, row_bytes);
                }
                continue;
            }
            if (observed.changes == before) {
                if (observed_changes) |window| {
                    if (batch.string(headers, "control")) |control|
                        if (http.equal(control, "snapshot-end")) try window.capture(value);
                }
                continue;
            }
            if (membership == null) try session.checkTagAdmission(headers);
            const payload = batch.field(value, "value").?;
            const wire_key = try session.readWireKey(value);
            if (wire_key.len > key_bytes) return error.ReceiptTooLarge;
            key_bytes -= wire_key.len;
            const operation = std.meta.stringToEnum(Operation, batch.string(headers, "operation").?).?;
            try session.shape.schema.readonly(session.shape.schema.context, memory, session.tx.writer.io, payload, .columns);
            const key = try session.encodeKey(memory, payload);
            if (key.len > key_bytes) return error.ReceiptTooLarge;
            key_bytes -= key.len;
            if (!try session.mutate(memory, state, key, wire_key, operation, payload, snapshot != null)) continue;
            if (membership) |*model| {
                if (operation == .delete) {
                    model.remove(key);
                } else {
                    try model.change(key, headers);
                }
            }
            if (observed_changes) |window| try window.capture(value);
        }
        if (receipt.messages.len == 0 or implicit_up_to_date) observed.up_to_date = receipt.info.up_to_date;
        if (!std.meta.eql(observed, receipt.info)) return error.InvalidBatch;
        if (membership) |*model| {
            if (model.dirty) try session.publishMembership(model);
        }
        if (snapshot) |*pending| {
            if (pending.dirty or !state.demand) try session.saveOnDemand(pending);
        }
        state.position = receipt.position;
    }

    fn loadStaging(session: Session, current_: State, allocator: Allocator) Error!progressive.Staging {
        const options = session.shape.limits.progressive orelse return error.UnsupportedShape;
        if (!current_.progress) return .{ .generation = @intCast(current_.revision) };
        var row: BlobRow = .{ .allocator = allocator, .limit = options.state_bytes };
        _ = try session.tx.execute(
            "SELECT state FROM smithers_electric_progressive WHERE shape_id=?",
            &.{session.id()},
            .{ .context = &row, .row = BlobRow.accept },
        );
        if (row.exceeded) return error.ProgressiveLimit;
        const staging = try progressive.Staging.decode(
            allocator,
            row.bytes orelse return error.Schema,
            options,
            session.shape.limits.messages,
            session.shape.limits.key_bytes,
        );
        if (staging.generation > @as(u64, @intCast(current_.revision))) return error.InvalidProgressiveState;
        if (staging.frontier) |frontier| if (!validPosition(frontier)) return error.InvalidProgressiveState;
        return staging;
    }

    fn saveStaging(session: Session, staging: *const progressive.Staging) Error!void {
        const options = session.shape.limits.progressive orelse return error.UnsupportedShape;
        const bytes = try staging.encode(session.allocator, options.state_bytes);
        defer session.allocator.free(bytes);
        const changed = try session.tx.execute(
            "INSERT INTO smithers_electric_progressive(shape_id,state) VALUES(?,?) ON CONFLICT(shape_id) DO UPDATE SET state=excluded.state",
            &.{ session.id(), .{ .blob = bytes } },
            null,
        );
        if (changed != 1) return error.Schema;
    }

    fn removeStaging(session: Session, state: *State) Error!void {
        if (!state.progress) return;
        const changed = try session.tx.execute("DELETE FROM smithers_electric_progressive WHERE shape_id=?", &.{session.id()}, null);
        if (changed != 1) return error.Schema;
        state.progress = false;
    }

    fn installProvisional(session: Session, staging: *progressive.Staging, subset: progressive.Subset) Error!usize {
        const limits = session.shape.limits;
        const options = limits.progressive orelse return error.UnsupportedShape;
        try subset.validate(@min(options.provisional_rows, limits.messages));
        if (subset.data.len == 0) return 0;
        var bytes = limits.batch_bytes;
        var keys = limits.batch_key_bytes;
        for (subset.data) |message| {
            try session.tx.writer.io.checkCancel();
            var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
            defer scratch.deinit();
            const memory = scratch.allocator();
            var checked = try bounded.admit(memory, message, bound(bytes), .{});
            defer checked.deinit();
            if (checked != .ok) return error.ProgressiveLimit;
            bytes -= checked.ok.bytes;
            if (try progressive.operation(checked.ok.value) != .insert) return error.UnreadableSubset;
            const row = try session.provisionalRow(memory, checked.ok.value);
            try chargeKeys(&keys, row.key, row.wire_key);
            if (staging.rows.getPtr(row.key)) |prior| {
                const previous = try session.provisionalRow(memory, prior.message);
                if (!http.equal(row.wire_key, previous.wire_key) or
                    !http.equal(row.json, previous.json)) return error.SubsetConflict;
                prior.message = message;
                prior.available = true;
            } else {
                if (staging.rows.count() == options.provisional_rows) return error.ProgressiveLimit;
                const key = try session.allocator.dupe(u8, row.key);
                try staging.rows.put(session.allocator, key, .{ .key = key, .message = message });
            }
        }

        var stored_bytes: usize = 0;
        for (staging.rows.values()) |entry| {
            var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
            defer scratch.deinit();
            const row = try session.provisionalRow(scratch.allocator(), entry.message);
            stored_bytes += row.key.len + row.wire_key.len + row.json.len;
            if (stored_bytes > limits.collection_bytes) return error.ProgressiveLimit;
        }
        try session.saveStaging(staging);
        return subset.data.len;
    }

    fn provisionalRow(session: Session, allocator: Allocator, message: Json) Error!Row {
        const headers = batch.field(message, "headers") orelse return error.UnreadableSubset;
        try session.checkTagAdmission(headers);
        const value = batch.field(message, "value") orelse return error.UnreadableSubset;
        const wire_key = try session.readWireKey(message);
        const policy = session.shape.schema;
        try policy.readonly(policy.context, allocator, session.tx.writer.io, value, .row);
        const key = try session.encodeKey(allocator, value);
        // TanStack compares retained rows structurally for overlapping inserts.
        const row = canonical.serialize(allocator, value) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidRow,
        };
        if (row.len > session.shape.limits.row_bytes) return error.ProgressiveLimit;
        return .{ .key = key, .wire_key = wire_key, .json = row };
    }

    fn readProvisional(session: Session, read: *Read, staging: *const progressive.Staging) Error!void {
        const allocator = read.arena.allocator();
        for (staging.rows.values()) |entry| {
            try session.tx.writer.io.checkCancel();
            const row = try session.provisionalRow(allocator, entry.message);
            if (!http.equal(row.key, entry.key)) return error.InvalidProgressiveState;
            try read.rows.append(allocator, row);
        }
        std.mem.sort(Row, read.rows.items, {}, struct {
            fn less(_: void, left: Row, right: Row) bool {
                return std.mem.order(u8, left.key, right.key) == .lt;
            }
        }.less);
    }

    fn advanceRoot(session: Session, state: *State, receipt: @FieldType(driver.Update, "apply"), observed_changes: ?*evidence.Window) Error!progressive.RootReceipt {
        if (state.position != null) {
            try session.apply(state, receipt, false, observed_changes);
            return .{ .installed = receipt.info };
        }
        const limits = session.shape.limits;
        if (!validPosition(receipt.position) or receipt.info.must_refetch or receipt.messages.len > limits.messages)
            return error.InvalidBatch;
        var staging = try session.loadStaging(state.*, session.allocator);
        if (receipt.first != (staging.frontier == null)) return error.InvalidBatch;
        if (staging.frontier) |previous| if (!http.equal(previous.handle, receipt.position.handle)) return error.InvalidBatch;

        var budget = limits.batch_bytes;
        var key_budget = limits.batch_key_bytes;
        var observed: batch.Info = .{};
        for (receipt.messages) |message| {
            try session.tx.writer.io.checkCancel();
            var checked = try bounded.admit(session.tx.writer.allocator, message, bound(budget), .{});
            defer checked.deinit();
            if (checked != .ok) return error.ProgressiveLimit;
            budget -= checked.ok.bytes;
            const value = checked.ok.value;
            const changes = observed.changes;
            batch.inspect(&observed, value) catch return error.InvalidBatch;
            if (observed.must_refetch or observed.subset_end) return error.UnsupportedShape;
            const headers = batch.field(value, "headers").?;
            try session.checkTagAdmission(headers);
            if (observed.changes != changes) {
                const op = progressive.operation(value) catch return error.InvalidBatch;
                const payload = batch.field(value, "value").?;
                const schema = session.shape.schema;
                try schema.readonly(schema.context, session.allocator, session.tx.writer.io, payload, .columns);
                const key = try session.encodeKey(session.allocator, payload);
                try chargeKeys(&key_budget, key, try session.readWireKey(value));
                // Until COMMIT, message borrows the caller's receipt. The key
                // and any provisional baseline belong to the transaction arena.
                try staging.appendChange(session.allocator, limits.messages, key, message, op);
            } else try staging.append(session.allocator, limits.messages, message);
        }
        if (receipt.messages.len == 0) observed.up_to_date = receipt.info.up_to_date;
        if (!std.meta.eql(observed, receipt.info)) return error.InvalidBatch;

        if (!observed.up_to_date) {
            staging.frontier = receipt.position;
            try session.saveStaging(&staging);
            return .{ .staged = observed };
        }
        var complete: batch.Info = .{};
        for (staging.log.items) |message| batch.inspect(&complete, message) catch return error.InvalidProgressiveState;
        // A bodyless 204 may establish the buffered log without a control item.
        const implicit_up_to_date = !complete.up_to_date;
        complete.up_to_date = true;
        try session.removeStaging(state);
        try session.apply(state, .{
            .position = receipt.position,
            .messages = staging.log.items,
            .info = complete,
            .first = true,
        }, implicit_up_to_date, observed_changes);
        return .{ .installed = complete };
    }

    fn checkTagAdmission(session: Session, headers: Json) Error!void {
        if (session.shape.limits.tagged != null) return;
        if (batch.field(headers, "event") != null) return error.UnsupportedShape;
        for ([_][]const u8{ "tags", "removed_tags", "active_conditions" }) |name| {
            if (batch.field(headers, name)) |items| {
                if (items != .array) return error.InvalidBatch;
                if (items.array.items.len != 0) return error.UnsupportedShape;
            }
        }
    }

    fn readWireKey(session: Session, message: Json) Error![]const u8 {
        const key = batch.string(message, "key") orelse return error.InvalidKey;
        if (key.len == 0 or !http.validText(key)) return error.InvalidKey;
        if (key.len > session.shape.limits.key_bytes) return error.ReceiptTooLarge;
        return key;
    }

    fn chargeKeys(budget: *usize, key: []const u8, wire_key: []const u8) Error!void {
        if (key.len + wire_key.len > budget.*) return error.ReceiptTooLarge;
        budget.* -= key.len + wire_key.len;
    }

    fn matchesTicket(session: Session, current_: State, ticket: progressive.Ticket) bool {
        return current_.version == ticket.schema_version and current_.version == session.shape.schema_version and
            http.equal(ticket.shape_id, session.shape.id);
    }

    fn loadOnDemand(session: Session, current_: State) Error!tracker.State {
        const limits = session.shape.limits.on_demand orelse return error.UnsupportedShape;
        if (current_.progress) return error.UnsupportedShape;
        if (!current_.demand) {
            if (current_.position != null) return error.UnsupportedShape;
            return tracker.State.empty(@intCast(current_.revision), limits);
        }
        var row: BlobRow = .{ .allocator = session.allocator, .limit = limits.state_bytes };
        _ = try session.tx.execute(
            "SELECT state FROM smithers_electric_on_demand WHERE shape_id=?",
            &.{session.id()},
            .{ .context = &row, .row = BlobRow.accept },
        );
        if (row.exceeded) return error.SnapshotLimit;
        const stored = try tracker.State.decode(session.allocator, row.bytes orelse return error.Schema, limits, session.shape.limits.key_bytes);
        const revision: u64 = @intCast(current_.revision);
        if (stored.generation >= revision) return error.InvalidSnapshotEvidence;
        var sequence = stored.generation;
        for (stored.receipts.items) |entry| {
            if (entry.receipt.revision > revision or entry.receipt.revision <= sequence) return error.InvalidSnapshotEvidence;
            sequence = entry.receipt.revision;
        }
        return stored;
    }

    fn saveOnDemand(session: Session, state: *const tracker.State) Error!void {
        const limits = session.shape.limits.on_demand orelse return error.UnsupportedShape;
        const bytes = try state.encode(session.allocator, limits.state_bytes);
        defer session.allocator.free(bytes);
        const changed = try session.tx.execute(
            "INSERT INTO smithers_electric_on_demand(shape_id,state) VALUES(?,?) ON CONFLICT(shape_id) DO UPDATE SET state=excluded.state",
            &.{ session.id(), .{ .blob = bytes } },
            null,
        );
        if (changed != 1) return error.Schema;
    }

    fn injectOnDemand(session: Session, current_: *State, work: InjectWork) Error!tracker.Outcome {
        const limits = session.shape.limits.on_demand orelse return error.UnsupportedShape;
        var pending = try session.loadOnDemand(current_.*);
        if (pending.generation != work.anchor.ticket.generation) return .stale;
        const replay = pending.find(work.id);
        if (replay == null and @as(u64, @intCast(current_.revision)) != work.anchor.revision) return .stale;

        const input = try session.sealSubset(work.subset);
        if (replay) |accepted| {
            if (!std.mem.eql(u8, &input.digest, &accepted.payload)) return error.SnapshotConflict;
            return .{ .replay = accepted.receipt };
        }
        try ensureRevision(current_.*);
        if (current_.rows > session.shape.limits.collection_rows or current_.bytes > session.shape.limits.collection_bytes)
            return error.ReceiptTooLarge;

        try pending.add(session.allocator, limits, session.shape.limits.key_bytes, work.subset.metadata, input.keys);
        var membership = try session.loadMembership(current_.*);
        var installed: usize = 0;
        var key_bytes = session.shape.limits.batch_key_bytes;
        for (work.subset.data, input.keys) |message, wire_key| {
            try session.tx.writer.io.checkCancel();
            var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
            defer scratch.deinit();
            const memory = scratch.allocator();
            const headers = batch.field(message, "headers").?;
            if (try pending.observe(headers, wire_key)) continue;
            try session.checkTagAdmission(headers);
            const value = batch.field(message, "value").?;
            const schema = session.shape.schema;
            try schema.readonly(schema.context, memory, session.tx.writer.io, value, .row);
            const key = try session.encodeKey(memory, value);
            try chargeKeys(&key_bytes, key, wire_key);
            _ = try session.mutate(memory, current_, key, wire_key, .insert, value, false);
            if (membership) |*model| try model.change(key, headers);
            installed += 1;
        }
        if (membership) |*model| {
            if (model.dirty) try session.publishMembership(model);
        }
        const receipt: tracker.Receipt = .{ .revision = @intCast(current_.revision + 1), .rows = installed };
        try pending.record(session.allocator, limits, .{ .id = work.id, .payload = input.digest, .receipt = receipt });
        try session.saveOnDemand(&pending);
        try session.publish(current_.*, current_.version);
        return .{ .installed = receipt };
    }

    fn sealSubset(session: Session, subset: progressive.Subset) Error!struct { digest: tracker.Digest, keys: []const []const u8 } {
        const limits = session.shape.limits;
        try subset.validate(limits.messages);
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        var number: [8]u8 = undefined;
        const metadata = subset.metadata;
        for ([_]u64{
            @intCast(metadata.snapshot_mark),           try tracker.decimal(metadata.xmin), try tracker.decimal(metadata.xmax),
            try tracker.decimal(metadata.database_lsn), metadata.xip_list.len,
        }) |value| {
            std.mem.writeInt(u64, &number, value, .little);
            hash.update(&number);
        }
        for (metadata.xip_list) |text| {
            std.mem.writeInt(u64, &number, try tracker.decimal(text), .little);
            hash.update(&number);
        }
        std.mem.writeInt(u64, &number, subset.data.len, .little);
        hash.update(&number);
        var bytes = limits.batch_bytes;
        const keys = try session.allocator.alloc([]const u8, subset.data.len);
        for (subset.data, keys) |message, *key| {
            try session.tx.writer.io.checkCancel();
            var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
            defer scratch.deinit();
            const memory = scratch.allocator();
            var checked = try bounded.admit(memory, message, bound(bytes), .{});
            defer checked.deinit();
            if (checked != .ok) return error.ReceiptTooLarge;
            bytes -= checked.ok.bytes;
            if (try progressive.operation(checked.ok.value) != .insert) return error.UnreadableSubset;
            key.* = try session.readWireKey(message);
            const encoded = canonical.serialize(memory, checked.ok.value) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.UnreadableSubset,
            };
            std.mem.writeInt(u64, &number, encoded.len, .little);
            hash.update(&number);
            hash.update(encoded);
        }
        return .{ .digest = hash.finalResult(), .keys = keys };
    }

    fn loadMembership(session: Session, current_: State) Error!?tags.State {
        const options = session.shape.limits.tagged orelse {
            if (current_.tagged) return error.UnsupportedShape;
            return null;
        };
        if (!current_.tagged) return tags.State.empty(session.allocator, options);
        var row: BlobRow = .{ .allocator = session.allocator, .limit = options.state_bytes };
        _ = try session.tx.execute(
            "SELECT state FROM smithers_electric_membership WHERE shape_id=?",
            &.{session.id()},
            .{ .context = &row, .row = BlobRow.accept },
        );
        if (row.exceeded) return error.MembershipLimit;
        return try tags.State.decode(session.allocator, options, row.bytes orelse return error.Schema, session.shape.limits.key_bytes);
    }

    fn publishMembership(session: Session, model: *const tags.State) Error!void {
        const bytes = try model.encode();
        defer session.allocator.free(bytes);
        const changed = try session.tx.execute(
            "INSERT INTO smithers_electric_membership(shape_id,state) VALUES(?,?) ON CONFLICT(shape_id) DO UPDATE SET state=excluded.state",
            &.{ session.id(), .{ .blob = bytes } },
            null,
        );
        if (changed != 1) return error.Schema;
    }

    fn encodeKey(session: Session, memory: Allocator, value: Json) Error![]const u8 {
        var projected = try session.shape.schema.key(session.shape.schema.context, memory, session.tx.writer.io, value);
        // JavaScript maps treat -0 and +0 as the same key.
        if (projected == .number and projected.number == 0) projected.number = 0;
        return wire.encodeKey(memory, projected, session.shape.limits.key_bytes) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.CollectionLimit => error.ReceiptTooLarge,
            else => error.InvalidKey,
        };
    }

    fn mutate(session: Session, memory: Allocator, state: *State, key_: []const u8, wire_key: []const u8, operation: Operation, payload: Json, sparse: bool) Error!bool {
        const limits = session.shape.limits;
        const prior = try session.readPrior(memory, key_);
        const old_bytes = if (prior) |old| old.size(key_) else 0;
        if (old_bytes > state.bytes) return error.Schema;
        if (prior) |old| if (!http.equal(old.wire_key, wire_key)) return error.InvalidKey;
        if (operation == .delete) {
            if (prior != null) try session.deleteRow(state, key_, old_bytes);
            return true;
        }
        if (operation == .update and prior == null) return if (sparse) false else error.MissingRow;

        var result = payload;
        var prior_document: ?std.json.Parsed(Json) = null;
        defer if (prior_document) |*document| document.deinit();
        if (prior) |old| {
            const document = json.parse(memory, old.json, .{ .max_frame = limits.row_bytes, .max_depth = 64 }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Schema,
            };
            prior_document = document;
            if (document.value != .object) return error.Schema;
            result = document.value;
            for (payload.object.keys(), payload.object.values()) |name, value| {
                try result.object.put(document.arena.allocator(), name, value);
            }
        }
        var ready = try bounded.admit(memory, result, bound(limits.row_bytes), .{});
        defer ready.deinit();
        if (ready != .ok) return error.ReceiptTooLarge;
        try session.shape.schema.readonly(session.shape.schema.context, memory, session.tx.writer.io, ready.ok.value, .row);
        if (!http.equal(key_, try session.encodeKey(memory, ready.ok.value))) return error.InvalidKey;
        const bytes = try std.json.Stringify.valueAlloc(memory, ready.ok.value, .{});
        const added = bytes.len + key_.len + wire_key.len;
        if (bytes.len > limits.row_bytes or added > limits.collection_bytes - (state.bytes - old_bytes) or
            (prior == null and state.rows == limits.collection_rows)) return error.ReceiptTooLarge;
        const changed = try session.tx.execute(
            "INSERT INTO smithers_electric_row(shape_id,row_key,wire_key,row_json) VALUES(?,?,?,?) " ++
                "ON CONFLICT(shape_id,row_key) DO UPDATE SET row_json=excluded.row_json",
            &.{ session.id(), .{ .text = key_ }, .{ .text = wire_key }, .{ .text = bytes } },
            null,
        );
        if (changed != 1) return error.Schema;
        state.bytes = state.bytes - old_bytes + added;
        if (prior == null) state.rows += 1;
        return true;
    }

    fn readPrior(session: Session, memory: Allocator, key_: []const u8) Error!?StoredRow {
        var prior: Prior = .{ .allocator = memory, .limits = session.shape.limits };
        _ = try session.tx.execute(
            "SELECT wire_key,row_json FROM smithers_electric_row WHERE shape_id=? AND row_key=?",
            &.{ session.id(), .{ .text = key_ } },
            .{ .context = &prior, .row = Prior.accept },
        );
        return prior.row;
    }

    fn deleteRow(session: Session, state: *State, key_: []const u8, bytes: usize) Error!void {
        if (state.rows == 0 or bytes > state.bytes) return error.Schema;
        const changed = try session.tx.execute(
            "DELETE FROM smithers_electric_row WHERE shape_id=? AND row_key=?",
            &.{ session.id(), .{ .text = key_ } },
            null,
        );
        if (changed != 1) return error.Schema;
        state.rows -= 1;
        state.bytes -= bytes;
    }

    fn readRows(session: Session, result: *Read) Error!void {
        if (result.state.rows > session.shape.limits.collection_rows or result.state.bytes > session.shape.limits.collection_bytes)
            return error.ReceiptTooLarge;
        var rows: Collect = .{ .result = result, .session = session };
        _ = try session.tx.execute(
            "SELECT row_key,wire_key,row_json FROM smithers_electric_row WHERE shape_id=? ORDER BY row_key COLLATE BINARY",
            &.{session.id()},
            .{ .context = &rows, .row = Collect.accept },
        );
        if (result.rows.items.len != result.state.rows or rows.bytes != result.state.bytes) return error.Schema;
    }

    fn id(session: Session) db.Value {
        return .{ .text = session.shape.id };
    }
};

const RowSize = struct {
    bytes: ?usize = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const size: *RowSize = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (size.bytes != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
        size.bytes = std.math.cast(usize, fields[0].value.integer) orelse return error.Schema;
    }
};

const BlobRow = struct {
    allocator: Allocator,
    limit: usize,
    exceeded: bool = false,
    bytes: ?[]const u8 = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *BlobRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.bytes != null or row.exceeded or fields.len != 1 or fields[0].value != .blob) return error.Schema;
        if (fields[0].value.blob.len > row.limit) {
            row.exceeded = true;
            return;
        }
        row.bytes = try row.allocator.dupe(u8, fields[0].value.blob);
    }
};

const StoredRow = struct {
    wire_key: []const u8,
    json: []const u8,

    fn size(row: StoredRow, key_: []const u8) usize {
        return row.wire_key.len + row.json.len + key_.len;
    }
};

const Operation = enum { insert, update, delete };

const Prior = struct {
    allocator: Allocator,
    limits: Limits,
    row: ?StoredRow = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const result: *Prior = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (result.row != null or fields.len != 2 or fields[0].value != .text or fields[1].value != .text) return error.Schema;
        if (fields[0].value.text.len > result.limits.key_bytes or fields[1].value.text.len > result.limits.row_bytes) return error.Schema;
        result.row = .{
            .wire_key = try result.allocator.dupe(u8, fields[0].value.text),
            .json = try result.allocator.dupe(u8, fields[1].value.text),
        };
    }
};

const Collect = struct {
    result: *Read,
    session: Session,
    bytes: usize = 0,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const output: *Collect = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const read = output.result;
        const session = output.session;
        const limits = session.shape.limits;
        if (read.rows.items.len == read.state.rows or fields.len != 3 or
            fields[0].value != .text or fields[1].value != .text or fields[2].value != .text) return error.Schema;
        const key_ = fields[0].value.text;
        const wire_key = fields[1].value.text;
        const bytes = fields[2].value.text;
        const size = key_.len +| wire_key.len +| bytes.len;
        if (key_.len > limits.key_bytes or wire_key.len > limits.key_bytes or bytes.len > limits.row_bytes or
            size > read.state.bytes - output.bytes) return error.Schema;
        var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
        defer scratch.deinit();
        const memory = scratch.allocator();
        var document = json.parse(memory, bytes, .{ .max_frame = limits.row_bytes, .max_depth = 64 }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.Schema;
        defer document.deinit();
        if (document.value != .object or wire_key.len == 0 or !http.validText(wire_key)) return error.Schema;
        const policy = session.shape.schema;
        policy.readonly(policy.context, memory, session.tx.writer.io, document.value, .row) catch |err| return storedRowError(err);
        const encoded_key = session.encodeKey(memory, document.value) catch |err| return storedRowError(err);
        if (!http.equal(key_, encoded_key)) return error.Schema;
        const allocator = read.arena.allocator();
        try read.rows.append(allocator, .{
            .key = try allocator.dupe(u8, key_),
            .wire_key = try allocator.dupe(u8, wire_key),
            .json = try allocator.dupe(u8, bytes),
        });
        output.bytes += size;
    }
};

fn storedRowError(err: Error) db.DatabaseError {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        else => error.Schema,
    };
}

fn bound(bytes: usize) bounded.Limits {
    return .{ .max_bytes = bytes, .max_depth = 64, .max_members = batch.max_messages, .max_total_members = 500_000, .max_nodes = 500_001 };
}

fn ensureRevision(state: State) Error!void {
    if (state.revision == std.math.maxInt(i64)) return error.RevisionExhausted;
}

fn optionalText(value: ?[]const u8) db.Value {
    return if (value) |text| .{ .text = text } else .null;
}

fn validPosition(position: driver.Position) bool {
    if (http.equal(position.offset, "-1")) return false;
    for ([_][]const u8{ position.handle, position.offset, position.cursor orelse "_" }) |field| {
        if (field.len == 0 or field.len > 4096 or !http.validText(field)) return false;
    }
    return true;
}

fn copyPosition(allocator: Allocator, position: ?driver.Position) Allocator.Error!?driver.Position {
    const current = position orelse return null;
    const handle = try allocator.dupe(u8, current.handle);
    errdefer allocator.free(handle);
    const offset = try allocator.dupe(u8, current.offset);
    errdefer allocator.free(offset);
    return .{ .handle = handle, .offset = offset, .cursor = if (current.cursor) |cursor| try allocator.dupe(u8, cursor) else null };
}
