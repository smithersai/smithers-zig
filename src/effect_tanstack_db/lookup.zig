//! First matching inner join against a second local collection's primary key.
const std = @import("std");
const store = @import("collection.zig");
const schema = @import("schema.zig");
const Allocator = std.mem.Allocator;

/// Both collections share one serialized owner. The key callback may borrow
/// from its row. Like the codecs, it must leave both sources unchanged.
pub fn Lookup(comptime Left: type, comptime Right: type, comptime foreignKey: fn (Left) ?schema.Key) type {
    return struct {
        const L = store.Collection(Left);
        const R = store.Collection(Right);

        pub const Options = struct {
            view: store.View = .committed,
            /// Combined encoded bytes of the matched pair.
            result_bytes: usize = 64 * 1024 * 1024,
        };
        pub const Pair = struct { left: Left, right: Right };
        pub const Snapshot = struct {
            storage: std.heap.ArenaAllocator,
            pair: ?Pair = null,
            /// Local committed versions at read time. Neither identifies
            /// optimistic overlays or a cross-collection transaction.
            left_version: u64,
            right_version: u64,

            pub fn deinit(self: *Snapshot) void {
                self.storage.deinit();
                self.* = undefined;
            }
        };

        /// Find the first joined pair in left collection order. Null or
        /// dangling foreign keys do not mask later matches. The caller owns
        /// the snapshot, even when empty. Its rows survive source teardown.
        pub fn read(allocator: Allocator, left: *const L, right: *const R, options: Options) !Snapshot {
            var snapshot = Snapshot{
                .storage = .init(allocator),
                .left_version = left.committedVersion(),
                .right_version = right.committedVersion(),
            };
            errdefer snapshot.deinit();
            const candidates = try left.rowsForView(allocator, options.view);
            defer allocator.free(candidates);
            for (candidates) |candidate| {
                const key = foreignKey(candidate) orelse continue;
                if (!key.valid()) return error.InvalidKey;
                const target = right.rowBytes(key, options.view) orelse continue;
                const id = left.codec.get_key(left.codec.context, candidate);
                const source = left.rowBytes(id, options.view) orelse return error.InvalidRow;
                if (source.len > options.result_bytes or target.len > options.result_bytes - source.len)
                    return error.ResultLimit;

                // Codecs may return strings borrowed directly from the input.
                const a = snapshot.storage.allocator();
                const l = try left.codec.decode(left.codec.context, a, try a.dupe(u8, source));
                const r = try right.codec.decode(right.codec.context, a, try a.dupe(u8, target));
                if (!id.equal(left.codec.get_key(left.codec.context, l)) or
                    !key.equal(right.codec.get_key(right.codec.context, r)) or
                    !key.equal(foreignKey(l) orelse return error.InvalidRow))
                    return error.InvalidRow;
                snapshot.pair = .{ .left = l, .right = r };
                break;
            }
            return snapshot;
        }

        /// Single-reader cursor. Notifications only invalidate the previous
        /// view. A read recomputes once, even after several publications.
        pub const Watch = struct {
            allocator: Allocator,
            left: *L,
            right: *R,
            options: Options,
            left_id: u64,
            right_id: u64,
            dirty: bool = true,

            /// Null means no publication. A non-null snapshot with a null
            /// pair means the current join is empty. Failure leaves it dirty.
            pub fn next(self: *Watch) !?Snapshot {
                if (!self.dirty) return null;
                const result = try read(self.allocator, self.left, self.right, self.options);
                self.dirty = false;
                return result;
            }

            /// On Busy both listeners stay registered. Retry after the
            /// collection callback returns.
            pub fn deinit(self: *Watch) error{Busy}!void {
                if (self.left.busy or self.right.busy) return error.Busy;
                _ = try self.left.unsubscribe(self.left_id);
                _ = try self.right.unsubscribe(self.right_id);
                self.allocator.destroy(self);
            }

            fn invalidate(context: ?*anyopaque) void {
                const self: *Watch = @ptrCast(@alignCast(context.?));
                self.dirty = true;
            }

            fn changedLeft(context: ?*anyopaque, _: []const L.Change) void {
                invalidate(context);
            }

            fn changedRight(context: ?*anyopaque, _: []const R.Change) void {
                invalidate(context);
            }

            fn committed(context: ?*anyopaque, _: u64) void {
                invalidate(context);
            }
        };

        /// Keep both sources at stable addresses until the watch is closed.
        /// The first next() always evaluates, even without any publications.
        pub fn watch(allocator: Allocator, left: *L, right: *R, options: Options) !*Watch {
            const cursor = try allocator.create(Watch);
            errdefer allocator.destroy(cursor);
            const first = switch (options.view) {
                .optimistic => try left.subscribe(.{ .context = cursor, .publish = Watch.changedLeft }, false),
                .committed => try left.subscribeCommitted(.{ .context = cursor, .publish = Watch.committed }, false),
            };
            errdefer _ = left.unsubscribe(first) catch unreachable;
            const second = switch (options.view) {
                .optimistic => try right.subscribe(.{ .context = cursor, .publish = Watch.changedRight }, false),
                .committed => try right.subscribeCommitted(.{ .context = cursor, .publish = Watch.committed }, false),
            };
            cursor.* = .{
                .allocator = allocator,
                .left = left,
                .right = right,
                .options = options,
                .left_id = first,
                .right_id = second,
            };
            return cursor;
        }
    };
}
