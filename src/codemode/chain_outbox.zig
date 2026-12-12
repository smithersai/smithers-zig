//! Opt-in private Chain state and evidence packed into one backing CAS.
const std = @import("std");
const chain = @import("chain.zig");
const lineage = @import("chain_lineage.zig");
const author = @import("author.zig");
const commit_port = @import("chain_commit.zig");
const events = @import("chain_events.zig");
const projection = @import("chain_journal_projection.zig");
const wire = @import("chain_outbox_wire.zig");
const lineage_wire = @import("chain_lineage_wire.zig");
const steering = @import("chain_steering.zig");
const model = @import("../journal/model.zig");
const redaction = @import("../journal/redaction.zig");
const storage = @import("../engine_store.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const cas_attempts = 8;
pub const max_reclaim = 256;
pub const Limits = wire.Limits;
pub const Error = storage.StoreError || projection.Error || error{ProjectionUnconfirmed};
pub const sql_ack = @import("chain_outbox_ack_sql.zig");
pub const testing = @import("chain_outbox_conformance.zig");

pub const Options = struct {
    backing: storage.Store,
    scope: projection.Scope,
    digest: crypto.Digest,
    redactor: redaction.Redactor,
    limits: Limits = .{},
    steering: ?steering.Options = null,
};

pub const Acknowledgement = struct {
    context: ?*const anyopaque,
    /// Verifies live committed destination evidence for the exact immutable
    /// source coordinate. The verification port never publishes missing data.
    confirms: *const fn (?*const anyopaque, Allocator, Io, projection.Record) Error!bool,
};

/// Keep this profile in its final address for the lifetime of its borrowed
/// runtime and source callbacks. It opens a new explicit native scope.
pub const Profile = struct {
    outbox: Outbox,
    driver: chain.Chain,

    pub fn init(profile: *Profile, allocator: Allocator, driver: chain.Chain, options: Options) Error!void {
        profile.outbox = try Outbox.init(allocator, options);
        profile.driver = driver;
        profile.driver.store = profile.outbox.store();
        profile.driver.event_commit = profile.outbox.port();
        profile.driver.digest = options.digest;
        profile.driver.steering_port = if (options.steering != null)
            .{ .context = &profile.outbox, .prepare = Outbox.prepareSteering, .verify = Outbox.verifySteering }
        else
            null;
    }

    pub fn deinit(profile: *Profile) void {
        profile.outbox.deinit();
        profile.* = undefined;
    }

    pub fn runtime(profile: *const Profile, seat: ?*const author.link.Entry) lineage.Runtime {
        return .{ .driver = &profile.driver, .author_entry = seat };
    }
};

pub const Outbox = struct {
    arena: std.heap.ArenaAllocator,
    options: Options,
    key: [80]u8,
    head: [73]u8,

    const table: storage.Store.VTable = .{ .load = loadSlot, .commit = commitSlot };

    pub fn init(allocator: Allocator, options: Options) Error!Outbox {
        try options.limits.validate();
        _ = try model.identifierLength(options.scope.run_id);
        _ = try model.identifierLength(options.scope.lineage_id);
        if (!lineage_wire.rootId(options.scope.chain)) return error.InvalidExecutionId;
        if (options.scope.chain.len != 0) _ = try model.identifierLength(options.scope.chain);
        if (options.steering) |configured| _ = try model.identifierLength(configured.queue_id);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var owned = options;
        if (owned.steering) |*configured| configured.queue_id = try scratch.dupe(u8, configured.queue_id);
        owned.scope = .{
            .run_id = try scratch.dupe(u8, options.scope.run_id),
            .lineage_id = try scratch.dupe(u8, options.scope.lineage_id),
            .chain = try scratch.dupe(u8, options.scope.chain),
            .generation = options.scope.generation,
        };
        const identity = try std.json.Stringify.valueAlloc(scratch, owned.scope, .{});
        defer scratch.free(identity);
        const hash = owned.digest.digest(identity) catch return error.IntegrityMismatch;
        const head = owned.digest.digest(owned.scope.chain) catch return error.IntegrityMismatch;
        return .{ .arena = arena, .options = owned, .key = "chain-outbox/v1/".* ++ hash, .head = "chain/v1/".* ++ head };
    }

    pub fn deinit(outbox: *Outbox) void {
        outbox.arena.deinit();
        outbox.* = undefined;
    }

    fn store(outbox: *const Outbox) storage.Store {
        return .{ .context = outbox, .vtable = &table };
    }

    fn port(outbox: *const Outbox) commit_port.Port {
        return .{ .state = outbox.store(), .chain = outbox.options.scope.chain, .context = outbox, .commit = commitEvidence };
    }

    fn prepareSteering(context: *const anyopaque, arena: Allocator, io: Io, request: steering.Request) @import("runner.zig").ScriptFailure!Json {
        const outbox: *const Outbox = @ptrCast(@alignCast(context));
        const stage: steering.Stage = .{
            .scope = outbox.options.scope,
            .digest = outbox.options.digest,
            .redactor = outbox.options.redactor,
            .state = outbox.store(),
            .commit = outbox.port(),
            .options = outbox.options.steering orelse return error.SteeringUnavailable,
        };
        return stage.prepare(arena, io, request);
    }

    fn verifySteering(context: *const anyopaque, arena: Allocator, io: Io, scope: []const u8) @import("runner.zig").ScriptFailure!void {
        const outbox: *const Outbox = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, scope, outbox.options.scope.chain)) return error.SteeringUnavailable;
        const policy = outbox.options.steering orelse return error.SteeringUnavailable;
        return steering.authorize(policy.authority, arena, io, outbox.options.scope);
    }

    pub fn source(outbox: *const Outbox) projection.Source {
        return .{ .context = outbox, .exact = exact };
    }

    /// Recovers the persisted projection frontier after a restart. All
    /// earlier coordinates had durable destination proof before reclamation.
    pub fn projectionCursor(outbox: *const Outbox, allocator: Allocator, io: Io, projector: *const projection.Projector) Error!projection.Cursor {
        const options = projector.options;
        const bound = outbox.source();
        if (!outbox.options.scope.eql(options.scope) or options.source.context != bound.context or options.source.exact != bound.exact)
            return error.InvalidCursor;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        try io.checkCancel();
        if (!try options.authority.verify(options.authority.context, scratch, io, options.scope)) return error.FenceLost;
        const current = try outbox.loadImage(scratch, io);
        if (!try options.authority.verify(options.authority.context, scratch, io, options.scope)) return error.FenceLost;
        var cursor = projector.cursor();
        cursor.next = current.image.first;
        return cursor;
    }

    /// Reclaims only a fully confirmed contiguous prefix. Re-reading and
    /// comparing the backing revision prevents dropping concurrent additions.
    pub fn reclaim(outbox: *const Outbox, allocator: Allocator, io: Io, next: u64, ack: Acknowledgement) Error!u64 {
        if (next > wire.past_end) return error.InvalidCursor;
        for (0..cas_attempts) |_| {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const scratch = arena.allocator();
            var current = try outbox.loadImage(scratch, io);
            const revision = current.revision orelse return error.ProjectionUnconfirmed;
            if (next <= current.image.first) return current.image.first;
            if (next > current.image.next() or next - current.image.first > max_reclaim) return error.InvalidCursor;
            const cut: usize = @intCast(next - current.image.first);
            for (current.image.events[0..cut], 0..) |entry, offset| {
                try io.checkCancel();
                var evidence_arena: std.heap.ArenaAllocator = .init(scratch);
                defer evidence_arena.deinit();
                const record = outbox.proven(@intCast(current.image.first + offset), entry);
                if (!try ack.confirms(ack.context, evidence_arena.allocator(), io, record)) return error.ProjectionUnconfirmed;
            }
            current.image.first = next;
            current.image.events = current.image.events[cut..];
            _ = outbox.persist(scratch, io, revision, current.image) catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return err,
            };
            return next;
        }
        return error.RevisionConflict;
    }

    const Loaded = struct { revision: ?u64, image: wire.Image };

    fn loadImage(outbox: *const Outbox, scratch: Allocator, io: Io) storage.StoreError!Loaded {
        try io.checkCancel();
        const backing = outbox.options.backing;
        const queue = if (outbox.options.steering) |configured| configured.queue_id else null;
        var saved = (try backing.load(scratch, io, &outbox.key)) orelse
            return .{ .revision = null, .image = .{ .scope = outbox.options.scope, .steering_queue = queue } };
        defer saved.deinit(scratch);
        const image = try wire.decode(scratch, saved.bytes, outbox.options.scope, saved.revision, outbox.options.limits);
        if (image.find(&outbox.head) == null or (image.steering_queue == null) != (queue == null)) return error.IntegrityMismatch;
        if (queue) |claimed| if (!std.mem.eql(u8, image.steering_queue.?, claimed)) return error.IntegrityMismatch;
        return .{ .revision = saved.revision, .image = image };
    }

    fn persist(outbox: *const Outbox, scratch: Allocator, io: Io, expected: ?u64, image: wire.Image) storage.StoreError!u64 {
        const revision = (expected orelse 0) + 1;
        if (revision > model.max_sequence) return error.RevisionOverflow;
        try image.validate(outbox.options.scope, revision, outbox.options.limits);
        const bytes = try std.json.Stringify.valueAlloc(scratch, image, .{});
        if (bytes.len > outbox.options.limits.packed_bytes) return error.StateTooLarge;
        const written = try outbox.options.backing.commit(scratch, io, &outbox.key, expected, bytes);
        if (written != revision) return error.CommitUncertain;
        return written;
    }

    fn loadSlot(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) storage.StoreError!?storage.Snapshot {
        const outbox: *const Outbox = @ptrCast(@alignCast(context));
        try outbox.validateId(id);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const current = try outbox.loadImage(arena.allocator(), io);
        const index = current.image.find(id) orelse return null;
        const slot = current.image.records[index];
        const owned = try allocator.dupe(u8, slot.body);
        return .{ .revision = slot.revision, .bytes = owned, .storage = owned };
    }

    fn commitSlot(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, expected: ?u64, body: []const u8) storage.StoreError!u64 {
        return commitEvidence(context, allocator, io, id, expected, body, .{});
    }

    fn commitEvidence(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, expected: ?u64, body: []const u8, capture: commit_port.Batch) storage.StoreError!u64 {
        const outbox: *const Outbox = @ptrCast(@alignCast(context));
        try outbox.validateId(id);
        if (body.len == 0 or body.len > outbox.options.limits.packed_bytes) return error.StateTooLarge;
        if (!std.unicode.utf8ValidateSlice(body)) return error.IntegrityMismatch;
        const batch = capture.events;
        const steering_slot = std.mem.startsWith(u8, id, steering.key_prefix);
        if (batch.len > 3 or (capture.reserve_event and (expected != null or batch.len != 0 or
            steering_slot or std.mem.startsWith(u8, id, "chain/v1/"))))
            return error.IntegrityMismatch;

        var prepared_arena: std.heap.ArenaAllocator = .init(allocator);
        defer prepared_arena.deinit();
        const prepared = prepared_arena.allocator();
        var evidence: [3][]const u8 = undefined;
        for (batch, evidence[0..batch.len]) |event, *encoded| {
            if (!event.inScope(outbox.options.scope.chain)) return error.IntegrityMismatch;
            const safe = try outbox.sanitize(prepared, event);
            encoded.* = events.encode(prepared, safe) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.ResourceLimit => error.StateTooLarge,
                else => error.IntegrityMismatch,
            };
            if (encoded.len > outbox.options.limits.event_bytes) return error.StateTooLarge;
        }

        for (0..cas_attempts) |_| {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const scratch = arena.allocator();
            var current = try outbox.loadImage(scratch, io);
            const index = current.image.find(id);
            const found: ?u64 = if (index) |slot| current.image.records[slot].revision else null;
            if (found != expected) return error.RevisionConflict;
            try validateBatch(current.revision, id, expected, batch);
            if (steering_slot) {
                const prior = if (index) |slot| current.image.records[slot].body else null;
                try steering.verifyUpdate(scratch, outbox.options.scope, outbox.options.digest, id, prior, body, batch);
            }
            if (batch.len != 0 and !steering_slot and !std.mem.startsWith(u8, id, "chain/v1/")) {
                const slot = index orelse return error.IntegrityMismatch;
                if (!current.image.records[slot].event_reserved) return error.IntegrityMismatch;
            }
            if (current.revision == null) {
                if (try outbox.options.backing.load(scratch, io, &outbox.head)) |previous| {
                    var legacy = previous;
                    legacy.deinit(scratch);
                    return error.IntegrityMismatch;
                }
            }
            if (index == null and current.image.records.len == outbox.options.limits.records) return error.StateTooLarge;
            var reserved: usize = @intFromBool(capture.reserve_event);
            for (current.image.records) |slot| if (slot.event_reserved and !std.mem.eql(u8, slot.id, id)) {
                reserved += 1;
            };
            if (current.image.events.len + batch.len + reserved > outbox.options.limits.event_count) return error.StateTooLarge;
            if (current.image.next() + batch.len > wire.past_end) return error.RevisionOverflow;
            const logical = (expected orelse 0) + 1;
            const physical = (current.revision orelse 0) + 1;
            if (physical > model.max_sequence) return error.RevisionOverflow;
            const slot: wire.Slot = .{ .id = id, .revision = logical, .body = body, .event_reserved = capture.reserve_event };
            if (index) |found_slot| {
                const updated = try scratch.dupe(wire.Slot, current.image.records);
                updated[found_slot] = slot;
                current.image.records = updated;
            } else {
                const updated = try std.mem.concat(scratch, wire.Slot, &.{ current.image.records, &.{slot} });
                std.mem.sortUnstable(wire.Slot, updated, {}, wire.lessThan);
                current.image.records = updated;
            }
            const records = try scratch.alloc(wire.Event, current.image.events.len + batch.len);
            @memcpy(records[0..current.image.events.len], current.image.events);
            for (evidence[0..batch.len], records[current.image.events.len..]) |encoded, *record| {
                record.* = .{ .revision = @intCast(physical), .body = encoded };
            }
            current.image.events = records;
            if (steering_slot) {
                const policy = outbox.options.steering orelse return error.IntegrityMismatch;
                steering.authorize(policy.authority, scratch, io, outbox.options.scope) catch |failure| return switch (failure) {
                    error.OutOfMemory, error.Canceled => |host| host,
                    else => error.StoreUnavailable,
                };
            }
            _ = outbox.persist(scratch, io, current.revision, current.image) catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return err,
            };
            return logical;
        }
        return error.RevisionConflict;
    }

    fn exact(context: ?*const anyopaque, allocator: Allocator, io: Io, scope: projection.Scope, position: u53) projection.Error!projection.Lookup {
        const outbox: *const Outbox = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        if (!outbox.options.scope.eql(scope)) return .stale;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const current = outbox.loadImage(arena.allocator(), io) catch |err| return switch (err) {
            error.OutOfMemory, error.Canceled => |host| host,
            error.IntegrityMismatch, error.StateTooLarge => error.DecodeFailed,
            else => error.ReadFailed,
        };
        if (position < current.image.first) return .stale;
        if (position == current.image.next()) {
            for (current.image.records) |slot| if (slot.event_reserved) return .pending;
        }
        if (position >= current.image.next()) return .missing;
        const entry = current.image.events[@intCast(position - current.image.first)];
        var record = outbox.proven(position, entry);
        record.event_json = try allocator.dupe(u8, record.event_json);
        return .{ .committed = record };
    }

    fn proven(outbox: *const Outbox, position: u53, evidence: wire.Event) projection.Record {
        return .{
            .scope = outbox.options.scope,
            .position = position,
            .revision = evidence.revision,
            .event_json = evidence.body,
        };
    }

    fn sanitize(outbox: *const Outbox, arena: Allocator, event: events.Event) storage.StoreError!events.Event {
        var copy = event;
        switch (copy.data) {
            .ChainStarted => |*value| {
                value.goal = try outbox.safeText(arena, value.goal);
                value.envelope = try outbox.redact(arena, value.envelope);
            },
            .LinkAuthored => |value| try outbox.verifyScript(arena, value.script),
            .CallSettled => |*value| {
                projection.validateCallKey(value.key) catch return error.IntegrityMismatch;
                if (value.link != value.key.link) return error.IntegrityMismatch;
                var executable: ?events.Script = null;
                if (std.mem.eql(u8, value.name, author.declaration.name) and value.result == .object) {
                    const script = value.result.object.get("text");
                    if (script) |selected| {
                        const digest = value.result.object.get("digest") orelse return error.IntegrityMismatch;
                        if (selected != .string or digest != .string) return error.IntegrityMismatch;
                        executable = .{ .text = selected.string, .digest = digest.string };
                        try outbox.verifyScript(arena, executable.?);
                    }
                }
                value.name = try outbox.safeText(arena, value.name);
                value.payload = try outbox.redact(arena, value.payload);
                value.result = try outbox.redact(arena, value.result);
                if (executable) |script| {
                    if (value.result != .object) return error.IntegrityMismatch;
                    const selected = value.result.object.get("text") orelse return error.IntegrityMismatch;
                    const digest = value.result.object.get("digest") orelse return error.IntegrityMismatch;
                    if (selected != .string or digest != .string or !std.mem.eql(u8, selected.string, script.text) or
                        !std.mem.eql(u8, digest.string, script.digest)) return error.IntegrityMismatch;
                }
            },
            .GateRejected => |*value| value.observation.message = try outbox.safeText(arena, value.observation.message),
            .LinkEnded => |*value| switch (value.outcome) {
                .To => |script| try outbox.verifyScript(arena, script),
                .Done => |*result| result.* = try outbox.redact(arena, result.*),
                .Park => |*reason| reason.message = try outbox.safeText(arena, reason.message),
            },
            // The steering stage redacts before writing any of these lines.
            // Its private receipt is compared to the entire event in the CAS.
            .SteeringDrained => if (outbox.options.steering == null) return error.IntegrityMismatch,
        }
        return copy;
    }

    fn validateBatch(revision: ?u64, id: []const u8, expected: ?u64, batch: []const events.Event) storage.StoreError!void {
        const head = std.mem.startsWith(u8, id, "chain/v1/");
        if (revision == null) {
            if (!head or expected != null or batch.len == 0 or batch[0].data != .ChainStarted)
                return error.IntegrityMismatch;
        }
        if (std.mem.startsWith(u8, id, steering.key_prefix)) {
            if (batch.len > 1 or (batch.len == 1 and batch[0].data != .SteeringDrained)) return error.IntegrityMismatch;
            return;
        }
        for (batch, 0..) |event, position| {
            if (head) {
                switch (event.data) {
                    .ChainStarted => if (position != 0 or expected != null or revision != null) return error.IntegrityMismatch,
                    .LinkAuthored, .LinkEnded => {},
                    .GateRejected => |value| if (value.observation.kind != .fuel) return error.IntegrityMismatch,
                    else => return error.IntegrityMismatch,
                }
            } else {
                switch (event.data) {
                    .CallSettled => {},
                    .GateRejected => |value| if (value.observation.kind != .shape) return error.IntegrityMismatch,
                    else => return error.IntegrityMismatch,
                }
            }
        }
    }

    fn verifyScript(outbox: *const Outbox, arena: Allocator, script: events.Script) storage.StoreError!void {
        const digest = outbox.options.digest.digestText(script.text) catch return error.IntegrityMismatch;
        if (!std.mem.eql(u8, &digest, script.digest) or !std.mem.eql(u8, try outbox.safeText(arena, script.text), script.text))
            return error.IntegrityMismatch;
    }

    fn validateId(outbox: *const Outbox, id: []const u8) storage.StoreError!void {
        try wire.validateId(id);
        if (std.mem.startsWith(u8, id, "chain/v1/") and !std.mem.eql(u8, id, &outbox.head)) return error.InvalidExecutionId;
    }

    fn safeText(outbox: *const Outbox, arena: Allocator, value: []const u8) storage.StoreError![]const u8 {
        const output = try outbox.redact(arena, .{ .string = value });
        return if (output == .string) output.string else error.IntegrityMismatch;
    }

    fn redact(outbox: *const Outbox, arena: Allocator, value: Json) storage.StoreError!Json {
        return outbox.options.redactor.apply(arena, value, outbox.options.limits.event_bytes) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| host,
            else => error.IntegrityMismatch,
        };
    }
};
