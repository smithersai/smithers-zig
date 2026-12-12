//! Scoped reactive views of a serialized local collection owner.
const std = @import("std");
const collection = @import("collection.zig");
const query = @import("query.zig");

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Io = std.Io;
pub const ReadError = Io.Cancelable || error{ Closed, Timeout, ObservationLimit, ReferenceLimit };
pub const Options = struct {
    view: collection.View = .committed,
    result_bytes: usize = 64 * 1024 * 1024,
};

/// An existing Collection remains the serialized owner of mutations and
/// subscription controls. Async readers access retained immutable snapshots.
pub fn LiveQuery(comptime Row: type) type {
    return struct {
        const Self = @This();
        const Source = collection.Collection(Row);
        const Plan = query.Plan(Row);
        const Buffer = struct {
            refs: std.atomic.Value(usize) = .init(1),
            allocator: Allocator,
            storage: Arena,
            values: []const Row,
            encoded: []const []const u8,
            source_version: u64,

            fn retain(buffer: *Buffer) error{ReferenceLimit}!Snapshot {
                var refs = buffer.refs.load(.monotonic);
                while (true) {
                    const next = std.math.add(usize, refs, 1) catch return error.ReferenceLimit;
                    refs = buffer.refs.cmpxchgWeak(refs, next, .monotonic, .monotonic) orelse return .{ .buffer = buffer };
                }
            }

            fn release(buffer: *Buffer) void {
                if (buffer.refs.fetchSub(1, .acq_rel) != 1) return;
                const allocator = buffer.allocator;
                buffer.storage.deinit();
                allocator.destroy(buffer);
            }
        };

        /// One retained result. Release exactly once. Rows borrow this
        /// snapshot and remain valid across writes and after scope close.
        pub const Snapshot = struct {
            buffer: *Buffer,

            pub fn rows(self: Snapshot) []const Row {
                return self.buffer.values;
            }

            pub fn sourceVersion(self: Snapshot) u64 {
                return self.buffer.source_version;
            }

            pub fn deinit(self: *Snapshot) void {
                self.buffer.release();
                self.* = undefined;
            }
        };

        pub const OpenResult = union(enum) { ok: *Self, fail: collection.LoadFailed };
        pub const Result = union(enum) { ok: Snapshot, fail: collection.LoadFailed };
        pub const WindowResult = union(enum) { ok, fail: collection.LoadFailed };

        /// Coalesces unread publications, including the initial result. Each
        /// handle owns its cursor. The query scope outlives its handles.
        pub const Rows = struct {
            owner: *Self,
            seen: ?u64 = null,

            pub fn next(self: *Rows, timeout: Io.Clock.Duration) ReadError!Result {
                const owner = self.owner;
                const io = owner.io;
                const deadline: Io.Timeout = .{ .deadline = .fromNow(io, timeout) };
                try owner.gate.lock(io);
                defer owner.gate.unlock(io);
                if (owner.readers == 128) return error.ObservationLimit;
                owner.readers += 1;
                defer owner.readers -= 1;
                while (true) {
                    if (owner.closed) return error.Closed;
                    if (self.seen != owner.generation) {
                        const result: Result = if (owner.failure) |failure|
                            .{ .fail = failure }
                        else
                            try owner.currentLocked();
                        self.seen = owner.generation;
                        return result;
                    }
                    owner.changed.waitTimeout(io, &owner.gate, deadline) catch |err| switch (err) {
                        error.Timeout => return error.Timeout,
                        error.Canceled => return error.Canceled,
                    };
                }
            }
        };

        allocator: Allocator,
        io: Io,
        source: *Source,
        plan: Plan,
        options: Options,
        registration: ?u64 = null,
        gate: Io.Mutex = .init,
        changed: Io.Condition = .init,
        latest: ?*Buffer = null,
        failure: ?collection.LoadFailed = null,
        generation: u64 = 0,
        readers: usize = 0,
        closed: bool = false,

        /// Keep the source, its codec, and plan expressions alive until the
        /// query closes. The allocator supports concurrent snapshot release.
        pub fn open(allocator: Allocator, io: Io, source: *Source, plan: Plan, options: Options) collection.HostError!OpenResult {
            try io.checkCancel();
            if (options.result_bytes == 0) return .{ .fail = .{ .cause = error.ResultLimit } };
            plan.validate() catch |err| return .{ .fail = .{ .cause = err } };
            const self = try allocator.create(Self);
            errdefer allocator.destroy(self);
            self.* = .{ .allocator = allocator, .io = io, .source = source, .plan = plan, .options = options };
            const id = switch (options.view) {
                .committed => source.subscribeCommitted(.{ .context = self, .publish = settled }, true),
                .optimistic => source.subscribe(.{ .context = self, .publish = visible }, true),
            };
            self.registration = id catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    allocator.destroy(self);
                    return .{ .fail = .{ .cause = err } };
                },
            };
            return .{ .ok = self };
        }

        /// Returns the last settled result. A failed local refill keeps that
        /// result available, and a subscriber can observe the load failure.
        pub fn current(self: *Self) ReadError!Result {
            try self.gate.lock(self.io);
            defer self.gate.unlock(self.io);
            if (self.closed) return error.Closed;
            return self.currentLocked();
        }

        fn currentLocked(self: *Self) ReadError!Result {
            if (self.latest) |latest| return .{ .ok = try latest.retain() };
            return .{ .fail = self.failure orelse .{ .cause = error.LoadFailed } };
        }

        pub fn subscribeRows(self: *Self) ReadError!Rows {
            try self.gate.lock(self.io);
            defer self.gate.unlock(self.io);
            if (self.closed) return error.Closed;
            return .{ .owner = self };
        }

        /// Serialized with source writes. Installs the new window only after
        /// this local refill succeeds.
        pub fn setWindow(self: *Self, offset: ?usize, limit: ?usize) Io.Cancelable!WindowResult {
            try self.io.checkCancel();
            if (self.registration == null) return .{ .fail = .{ .cause = error.Closed } };
            var candidate = self.plan;
            candidate.setWindow(offset, limit) catch |err| return .{ .fail = .{ .cause = err } };
            const result = self.project(candidate, self.source.committedVersion()) catch |err|
                return .{ .fail = .{ .cause = err } };
            self.plan = candidate;
            self.install(result);
            return .ok;
        }

        /// Serialized with source writes and query window changes.
        pub fn getWindow(self: *const Self) ?query.Window {
            return self.plan.window;
        }

        pub fn close(self: *Self) error{Busy}!void {
            if (self.registration) |id| {
                _ = try self.source.unsubscribe(id);
                self.registration = null;
            }
            self.gate.lockUncancelable(self.io);
            self.closed = true;
            const held = self.latest;
            self.latest = null;
            self.changed.broadcast(self.io);
            self.gate.unlock(self.io);
            if (held) |buffer| buffer.release();
        }

        /// Close and join readers before destroying the query owner.
        pub fn deinit(self: *Self) error{ Busy, SubscribersActive }!void {
            try self.close();
            self.gate.lockUncancelable(self.io);
            const ready = self.readers == 0;
            self.gate.unlock(self.io);
            if (!ready) return error.SubscribersActive;
            self.allocator.destroy(self);
        }

        fn settled(context: ?*anyopaque, version: u64) void {
            const owner: *Self = @ptrCast(@alignCast(context orelse return));
            owner.refresh(version);
        }

        fn visible(context: ?*anyopaque, _: []const Source.Change) void {
            const owner: *Self = @ptrCast(@alignCast(context orelse return));
            owner.refresh(owner.source.committedVersion());
        }

        fn refresh(self: *Self, version: u64) void {
            const result = self.project(self.plan, version) catch |err| {
                self.gate.lockUncancelable(self.io);
                defer self.gate.unlock(self.io);
                self.failure = .{ .cause = err };
                self.generation +%= 1;
                self.changed.broadcast(self.io);
                return;
            };
            self.install(result);
        }

        fn project(self: *Self, plan: Plan, version: u64) !*Buffer {
            var scratch: Arena = .init(self.allocator);
            defer scratch.deinit();
            const temporary = scratch.allocator();
            const input = try self.source.rowsForView(temporary, self.options.view);
            const output = try plan.runRows(temporary, input);
            var storage: Arena = .init(self.allocator);
            errdefer storage.deinit();
            const memory = storage.allocator();
            const values = try memory.alloc(Row, output.len);
            const encoded = try memory.alloc([]const u8, output.len);
            const codec = self.source.codec;
            var remaining = self.options.result_bytes;
            for (output, values, encoded) |row, *value, *wire| {
                const key = codec.get_key(codec.context, row);
                const stored = self.source.rowBytes(key, self.options.view) orelse return error.InvalidRow;
                if (stored.len > remaining) return error.ResultLimit;
                remaining -= stored.len;
                wire.* = try memory.dupe(u8, stored);
                value.* = try codec.decode(codec.context, memory, wire.*);
                if (!key.equal(codec.get_key(codec.context, value.*))) return error.InvalidRow;
            }
            const result = try self.allocator.create(Buffer);
            result.* = .{ .allocator = self.allocator, .storage = storage, .values = values, .encoded = encoded, .source_version = version };
            return result;
        }

        fn install(self: *Self, result: *Buffer) void {
            self.gate.lockUncancelable(self.io);
            const old = self.latest;
            const unchanged = self.failure == null and old != null and equalRows(old.?.encoded, result.encoded);
            self.latest = result;
            self.failure = null;
            if (!unchanged) {
                self.generation +%= 1;
                self.changed.broadcast(self.io);
            }
            self.gate.unlock(self.io);
            if (old) |previous| previous.release();
        }

        fn equalRows(left: []const []const u8, right: []const []const u8) bool {
            if (left.len != right.len) return false;
            for (left, right) |before, after| if (!std.mem.eql(u8, before, after)) return false;
            return true;
        }
    };
}
