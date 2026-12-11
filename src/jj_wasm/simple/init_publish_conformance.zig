// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const init_plan = @import("init_plan.zig");
const index_compact = @import("index_compact.zig");
const init_publish = @import("init_publish.zig");
const object = @import("object.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

const Fixture = struct {
    plan: init_plan.Plan,
    root_index: index_compact.Owned,
    first_index: index_compact.Owned,

    fn init(seed: u8) !Fixture {
        const change: object.ChangeId = @splat(seed);
        var plan = try init_plan.plan(allocator, .{
            .change_id = change,
            .signature = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 200 } },
            .operation = .{
                .start_time = .{ .millis_since_epoch = 190 },
                .end_time = .{ .millis_since_epoch = 201 },
                .hostname = "flows",
                .username = "flows",
            },
        });
        errdefer plan.deinit();
        var root = try index_compact.root(allocator);
        errdefer root.deinit();
        const first = try index_compact.initial(allocator, plan.commit.id, change);
        return .{ .plan = plan, .root_index = root, .first_index = first };
    }

    fn indexes(fixture: *const Fixture) init_publish.PreparedIndex {
        return .{ .root = part(&fixture.root_index), .initial = part(&fixture.first_index) };
    }

    fn part(index: *const index_compact.Owned) init_publish.IndexPart {
        return .{
            .segment_id = index.segment_id,
            .segment_bytes = index.segment_bytes.?,
            .association_bytes = &index.association_bytes,
        };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.first_index.deinit();
        fixture.root_index.deinit();
        fixture.plan.deinit();
    }
};

const Names = struct {
    counter: u8 = 0,

    fn next(context: ?*anyopaque, _: Io) Io.RandomSecureError![16]u8 {
        const self: *Names = @ptrCast(@alignCast(context.?));
        self.counter += 1;
        return @splat(self.counter);
    }

    fn name(comptime byte: u8) []const u8 {
        return comptime &(".jj.tmp-".* ++ std.fmt.bytesToHex(@as([16]u8, @splat(byte)), .lower));
    }

    fn configure(self: *Names) init_publish.Names {
        return .{ .context = self, .next = next };
    }
};

test "init publishes a verified self-contained workspace and reuses its exact head on retry" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(10);
    defer planned.deinit();
    var names: Names = .{};
    const options: init_publish.Options = .{ .names = names.configure() };
    const operation = planned.plan.operation.id;
    const first = try init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), options);
    try testing.expectEqual(init_publish.Outcome{ .initialized = operation }, first);
    const checkout = try fixture.dir.readFileAlloc(io, ".jj/working_copy/checkout", allocator, .limited(128));
    defer allocator.free(checkout);
    try testing.expectEqualSlices(u8, planned.plan.checkout, checkout);
    try testing.expectError(error.FileNotFound, fixture.dir.statFile(io, Names.name(1), .{}));
    const before = try fixture.dir.statFile(io, ".jj", .{});
    try testing.expectEqual(@as(u32, 0o700), @as(u32, @intCast(before.permissions.toMode() & 0o777)));

    var other = try Fixture.init(11);
    defer other.deinit();
    const second = try init_publish.publish(allocator, io, fixture.dir, &other.plan, other.indexes(), options);
    try testing.expectEqual(init_publish.Outcome{ .already_initialized = operation }, second);
    try testing.expectEqual(@as(u8, 1), names.counter);
    try testing.expectEqual(before.inode, (try fixture.dir.statFile(io, ".jj", .{})).inode);
}

test "init preserves an unrecognized existing directory and refuses a metadata symlink" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(20);
    defer planned.deinit();
    try fixture.dir.createDir(io, ".jj", Dir.Permissions.fromMode(0o700));
    try fixture.dir.writeFile(io, .{ .sub_path = ".jj/sentinel", .data = "existing metadata" });
    var names: Names = .{};
    const options: init_publish.Options = .{ .names = names.configure() };
    try testing.expectError(error.ObjectNotFound, init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), options));
    try Dir.rename(fixture.dir, ".jj", fixture.dir, "retained", io);
    try fixture.dir.symLink(io, "retained", ".jj", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), options));
    const sentinel = try fixture.dir.readFileAlloc(io, "retained/sentinel", allocator, .limited(128));
    defer allocator.free(sentinel);
    try testing.expectEqualStrings("existing metadata", sentinel);
    try testing.expectEqual(@as(u8, 0), names.counter);
}

test "init retries past occupied and interrupted private stage names without adopting them" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(30);
    defer planned.deinit();
    try fixture.dir.createDir(io, Names.name(1), Dir.Permissions.fromMode(0o700));
    try fixture.dir.writeFile(io, .{ .sub_path = (comptime Names.name(1)) ++ "/sentinel", .data = "from a different writer" });
    var names: Names = .{};
    const failure = struct {
        fn rename(_: ?*anyopaque, _: Io, _: Dir, _: Dir) Dir.RenamePreserveError!void {
            return error.HardwareFailure;
        }
    };
    try testing.expectError(error.HardwareFailure, init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), .{
        .names = names.configure(),
        .rename_exclusive = .{ .rename = failure.rename },
    }));
    try testing.expectError(error.FileNotFound, fixture.dir.statFile(io, ".jj", .{}));
    try testing.expectEqual(Io.File.Kind.directory, (try fixture.dir.statFile(io, (comptime Names.name(2)) ++ "/.flows-jj-init", .{})).kind);
    names.counter = 0;
    const result = try init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), .{ .names = names.configure() });
    try testing.expectEqual(init_publish.Outcome{ .initialized = planned.plan.operation.id }, result);
    try testing.expectEqual(@as(u8, 3), names.counter);
    try testing.expectEqual(Io.File.Kind.directory, (try fixture.dir.statFile(io, (comptime Names.name(2)) ++ "/.jj", .{})).kind);
    const sentinel = try fixture.dir.readFileAlloc(io, (comptime Names.name(1)) ++ "/sentinel", allocator, .limited(128));
    defer allocator.free(sentinel);
    try testing.expectEqualStrings("from a different writer", sentinel);
}

test "init reports a sync failure after rename and verifies the durable result on retry" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(40);
    defer planned.deinit();
    var names: Names = .{};
    const Failure = struct {
        published: bool = false,
        phase: ?init_publish.Observer.Phase = null,
        fault: ?init_publish.Error = null,

        fn observe(context: ?*anyopaque, phase: init_publish.Observer.Phase, fault: init_publish.Error) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.phase = phase;
            self.fault = fault;
        }

        fn rename(context: ?*anyopaque, io_dep: Io, from: Dir, to: Dir) Dir.RenamePreserveError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try (init_publish.RenameExclusive{}).rename(null, io_dep, from, to);
            self.published = true;
        }

        fn sync(context: ?*anyopaque, io_dep: Io, dir: Dir) init_publish.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.published) return error.InputOutput;
            return (init_publish.SyncDirectory{}).sync(null, io_dep, dir);
        }
    };
    var failure: Failure = .{};
    try testing.expectError(error.PublishUncertain, init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), .{
        .names = names.configure(),
        .rename_exclusive = .{ .context = &failure, .rename = Failure.rename },
        .directory_sync = .{ .context = &failure, .sync = Failure.sync },
        .observer = .{ .context = &failure, .fault = Failure.observe },
    }));
    try testing.expectEqual(init_publish.Observer.Phase.publication_confirmation, failure.phase.?);
    try testing.expectEqual(error.InputOutput, failure.fault.?);
    const result = try init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), .{ .names = names.configure() });
    try testing.expectEqual(init_publish.Outcome{ .already_initialized = planned.plan.operation.id }, result);
    try testing.expectEqual(@as(u8, 1), names.counter);
}

test "init accepts the competing valid winner without replacing its .jj metadata" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(50);
    defer planned.deinit();
    var winner = try Fixture.init(51);
    defer winner.deinit();
    const Race = struct {
        winner: *Fixture,

        fn rename(context: ?*anyopaque, io_dep: Io, from: Dir, to: Dir) Dir.RenamePreserveError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const result = init_publish.publish(allocator, io_dep, to, &self.winner.plan, self.winner.indexes(), .{}) catch return error.HardwareFailure;
            if (result != .initialized) return error.HardwareFailure;
            return (init_publish.RenameExclusive{}).rename(null, io_dep, from, to);
        }
    };
    var race: Race = .{ .winner = &winner };
    const options: init_publish.Options = .{ .rename_exclusive = .{ .context = &race, .rename = Race.rename } };
    const result = try init_publish.publish(allocator, io, fixture.dir, &planned.plan, planned.indexes(), options);
    try testing.expectEqual(init_publish.Outcome{ .already_initialized = winner.plan.operation.id }, result);
}

test "init rejects a wrong operation to index binding before taking a stage name" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(60);
    defer planned.deinit();
    var wrong = planned.indexes();
    wrong.initial.association_bytes = wrong.root.association_bytes;
    var names: Names = .{};
    try testing.expectError(error.InvalidIndex, init_publish.publish(allocator, io, fixture.dir, &planned.plan, wrong, .{ .names = names.configure() }));
    try testing.expectEqual(@as(u8, 0), names.counter);
    try testing.expectError(error.FileNotFound, fixture.dir.statFile(io, ".jj", .{}));
}

test "init verifies staged index change identity against the stored working commit" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    var planned = try Fixture.init(70);
    defer planned.deinit();
    var wrong = try index_compact.initial(allocator, planned.plan.commit.id, @splat(71));
    defer wrong.deinit();
    var indexes = planned.indexes();
    indexes.initial = Fixture.part(&wrong);
    var names: Names = .{};
    try testing.expectError(error.InvalidIndex, init_publish.publish(allocator, io, fixture.dir, &planned.plan, indexes, .{ .names = names.configure() }));
    try testing.expectEqual(Io.File.Kind.directory, (try fixture.dir.statFile(io, (comptime Names.name(1)) ++ "/.flows-jj-init", .{})).kind);
    try testing.expectError(error.FileNotFound, fixture.dir.statFile(io, ".jj", .{}));
}
