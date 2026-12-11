// SPDX-License-Identifier: AGPL-3.0-or-later
const std = @import("std");
const ffi = @import("smithers_ffi");
const status = ffi.working_status;
const Io = std.Io;
const Allocator = std.mem.Allocator;

fn read(_: ?*anyopaque, _: Allocator, io: Io, path: []const u8) (Allocator.Error || Io.Cancelable)!status.Read {
    try io.checkCancel();
    if (!std.mem.eql(u8, path, "/fixture")) return .{ .err = .{ .code = .not_found, .message = "repository not found" } };
    return .{ .snapshot = .{
        .backend = .git,
        .working_commit = "cafebabe",
        .change_id = "kqvxxxxyzz",
        .parents = &.{},
        .changes = &.{.{ .path = "notes.txt", .after = .{ .file = "new\n" } }},
    } };
}

fn provide() ffi.status_abi.Abi {
    return .{
        .allocator = std.heap.c_allocator,
        .io = Io.Threaded.global_single_threaded.io(),
        .reader = .{ .context = null, .read = read },
    };
}

comptime {
    ffi.status_abi.exportWorkingTreeStatus(provide);
}
