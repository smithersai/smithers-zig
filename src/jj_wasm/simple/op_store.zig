// SPDX-License-Identifier: Apache-2.0
//! Native codec for Jujutsu's simple_op_store at 1d7ce38.
const std = @import("std");
const encoder = @import("op_store/encode.zig");
const model = @import("op_store/model.zig");
const operation = @import("op_store/operation.zig");
const view = @import("op_store/view.zig");
const wire = @import("op_store/wire.zig");

pub const ObjectIdLength = model.ObjectIdLength;
pub const OperationId = model.OperationId;
pub const ViewId = model.ViewId;
pub const Operation = model.Operation;
pub const View = model.View;
pub const RefTarget = model.RefTarget;
pub const RemoteRefState = model.RemoteRefState;
pub const DecodedOperation = Decoded(Operation);
pub const DecodedView = Decoded(View);
pub const ViewOptions = view.Options;
pub const Error = wire.Error;
pub const max_object_bytes = wire.max_object_bytes;
pub const root_operation_id = model.root_operation_id;
pub const root_view_id = model.root_view_id;

/// Return caller-owned protobuf for a normalized, persistable operation.
pub const encodeOperation = encoder.operation;
/// Return caller-owned protobuf for a view with ordered, unique set and map entries.
pub const encodeView = encoder.view;

fn Decoded(comptime T: type) type {
    return struct {
        value: T,
        arena: std.heap.ArenaAllocator,

        pub fn deinit(decoded: *@This()) void {
            decoded.arena.deinit();
            decoded.* = undefined;
        }
    };
}

/// The decoded operation borrows its own snapshot of the protobuf input.
pub fn decodeOperation(allocator: std.mem.Allocator, bytes: []const u8) Error!DecodedOperation {
    if (bytes.len > max_object_bytes) return error.OpStoreObjectTooLarge;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const copy = try owner.dupe(u8, bytes);
    return .{ .value = try operation.decode(owner, copy), .arena = arena };
}

/// The decoded view owns the input and all normalized collection storage.
pub fn decodeView(allocator: std.mem.Allocator, bytes: []const u8, options: ViewOptions) Error!DecodedView {
    if (bytes.len > max_object_bytes) return error.OpStoreObjectTooLarge;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const copy = try owner.dupe(u8, bytes);
    return .{ .value = try view.decode(owner, copy, options), .arena = arena };
}

/// Create the virtual view named by the store's distinguished zero ID.
pub fn rootView(allocator: std.mem.Allocator, root_commit: []const u8) std.mem.Allocator.Error!DecodedView {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const head = try owner.dupe(u8, root_commit);
    const heads = try owner.dupe([]const u8, &.{head});
    return .{ .value = .{ .head_ids = heads }, .arena = arena };
}

test {
    _ = @import("op_store/conformance.zig");
}
