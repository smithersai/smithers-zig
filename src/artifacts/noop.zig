//! The honest refusal for a composition without artifact storage. Every method
//! is unavailable unless the composition supplies it.
const std = @import("std");
const contract = @import("store.zig");
const Allocator = std.mem.Allocator;
const Error = contract.ArtifactStoreError;
const VTable = contract.Store.VTable;

pub const Overrides = struct {
    context: *anyopaque,
    put: ?@FieldType(VTable, "put") = null,
    get: ?@FieldType(VTable, "get") = null,
    has: ?@FieldType(VTable, "has") = null,
    find_missing: ?@FieldType(VTable, "find_missing") = null,
};

pub const NoopStore = struct {
    overrides: ?Overrides = null,

    pub fn store(noop: *NoopStore) contract.Store {
        return .{ .context = noop, .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing } };
    }

    fn supplied(ctx: *anyopaque) Error!Overrides {
        const noop: *NoopStore = @ptrCast(@alignCast(ctx));
        return noop.overrides orelse error.Unavailable;
    }

    fn put(ctx: *anyopaque, runtime: contract.Runtime, allocator: Allocator, address: contract.Digest, bytes: []const u8) Error!void {
        const overrides = try supplied(ctx);
        const method = overrides.put orelse return error.Unavailable;
        return method(overrides.context, runtime, allocator, address, bytes);
    }

    fn get(ctx: *anyopaque, runtime: contract.Runtime, allocator: Allocator, address: contract.Digest) Error!contract.Read {
        const overrides = try supplied(ctx);
        const method = overrides.get orelse return error.Unavailable;
        return method(overrides.context, runtime, allocator, address);
    }

    fn has(ctx: *anyopaque, runtime: contract.Runtime, allocator: Allocator, address: contract.Digest) Error!bool {
        const overrides = try supplied(ctx);
        const method = overrides.has orelse return error.Unavailable;
        return method(overrides.context, runtime, allocator, address);
    }

    fn findMissing(
        ctx: *anyopaque,
        runtime: contract.Runtime,
        allocator: Allocator,
        addresses: []const contract.Digest,
    ) Error![]contract.Digest {
        const overrides = try supplied(ctx);
        const method = overrides.find_missing orelse return error.Unavailable;
        return method(overrides.context, runtime, allocator, addresses);
    }
};
