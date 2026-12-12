//! Bounded JSON round trips at the durable memory boundary.
const std = @import("std");
const bounded_json = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const rows = @import("row.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
const Json = std.json.Value;

pub fn admit(allocator: Allocator, value: Json) Error!bounded_json.Result {
    var admitted = try bounded_json.admit(allocator, value, .{ .max_bytes = 16 * 1024 * 1024, .max_depth = 128, .max_members = 1_000_000, .max_nodes = 1_000_000 }, .{ .stringify_non_finite = true });
    if (admitted == .ok) return admitted;
    admitted.deinit();
    return error.InvalidArgument;
}

pub fn render(allocator: Allocator, value: Json) Error![]const u8 {
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    bounded_json.writeAdmitted(&output.writer, value) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidArgument,
    };
    return output.toOwnedSlice();
}

pub fn canonicalMetadata(allocator: Allocator, value: Json) Error![]const u8 {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const scratch = memory.allocator();
    var admitted = try admit(scratch, value);
    defer admitted.deinit();
    const encoded = canonical.serialize(scratch, admitted.ok.value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidArgument,
    };
    const projected = rows.readJson(scratch, encoded) catch |err| return model.fromDatabase(err);
    var ordered = try admit(scratch, projected);
    defer ordered.deinit();
    return render(allocator, ordered.ok.value);
}
