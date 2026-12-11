//! Synthetic append/checkpoint contracts verified with FixtureStore.ts at
//! Smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6 and Effect 4.1.1.
const std = @import("std");
const builtin = @import("builtin");
const recorded = @import("recorded_model.zig");
const file = @import("recorded_file.zig");
const fs = @import("recorded_store_fs.zig");
const scopes = @import("../scope.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

const request =
    \\{"modelId":"test:model","system":[],"messages":[],"tools":[],"params":{}}
;
const simple_call = "{\"model\":\"test:model\",\"request\":" ++ request ++ ",\"events\":[{\"type\":\"settle\",\"stopReason\":\"stop\"}]}";
const base = "{\"calls\":[" ++ simple_call ++ "]}";
const line = "{\"index\":0,\"call\":" ++ simple_call ++ "}\n";

fn call(input: std.json.Value) recorded.RecordedCall {
    return .{ .model = "test:model", .request = input, .events = &.{.{ .settle = .{ .stopReason = .stop } }} };
}

fn read(dir: Dir, name: []const u8) ![]u8 {
    return dir.readFileAlloc(io, name, allocator, .limited(64 * 1024));
}

fn absent(dir: Dir, name: []const u8) !void {
    try testing.expectError(error.FileNotFound, dir.statFile(io, name, .{ .follow_symlinks = false }));
}

fn assertCount(directory: Dir, name: []const u8, count: usize) !void {
    var fixture = (try file.load(allocator, io, directory, name, .{})) orelse return error.MissingFixture;
    defer fixture.deinit();
    try testing.expectEqual(count, fixture.calls.len);
}

test "file store preserves its base until flush, appends one line, and reloads after releasing the lock" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json", .data = base });
    var first = try file.Store.init(allocator, io, tmp.dir, "fixture.json", .{});
    var other = try file.Store.init(allocator, io, tmp.dir, "fixture.json", .{});
    try first.append(call(input.value));
    const previous = try read(tmp.dir, "fixture.json");
    defer allocator.free(previous);
    try testing.expectEqualStrings(base, previous);
    const one = try read(tmp.dir, "fixture.json.journal");
    defer allocator.free(one);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, one, "\n"));
    try testing.expect(std.mem.startsWith(u8, one, "{\"index\":1,\"call\":"));
    try testing.expectError(error.FixtureLocked, other.append(call(input.value)));
    try first.append(call(input.value));
    const two = try read(tmp.dir, "fixture.json.journal");
    defer allocator.free(two);
    try testing.expect(std.mem.startsWith(u8, two, one));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, two, "\n"));
    var live = (try first.load(allocator)) orelse return error.MissingFixture;
    defer live.deinit();
    try testing.expectEqual(@as(usize, 3), live.calls.len);
    try first.flush();
    try absent(tmp.dir, "fixture.json.lock");
    try absent(tmp.dir, "fixture.json.journal");
    try assertCount(tmp.dir, "fixture.json", 3);
    try other.append(call(input.value));
    try other.close();
    try assertCount(tmp.dir, "fixture.json", 4);
    try first.close();
    try testing.expectError(error.FixtureClosed, first.load(allocator));
}

test "scope close checkpoints a journal even on failure and makes no replay-only writes" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    var store = try file.Store.init(allocator, io, tmp.dir, "fresh.json", .{});
    var lifetime = scopes.Scope.init(allocator, io, .sequential);
    defer {
        var fallback = lifetime.close(.success);
        fallback.deinit();
    }
    try store.bindScope(&lifetime);
    var with_failure = call(input.value);
    with_failure.failure = .{ .code = .transport, .message = "synthetic failure", .retryAfterMillis = 42 };
    try store.append(with_failure);
    try absent(tmp.dir, "fresh.json");
    var report = lifetime.close(.{ .failure = error.TestFailure });
    defer report.deinit();
    var cursor: usize = 0;
    try testing.expectEqual(@as(?anyerror, null), report.nextFailure(&cursor));
    try absent(tmp.dir, "fresh.json.journal");
    try absent(tmp.dir, "fresh.json.lock");
    const before = try read(tmp.dir, "fresh.json");
    defer allocator.free(before);
    try testing.expect(std.mem.find(u8, before, "_tag") == null);
    try testing.expect(std.mem.endsWith(u8, before, "\n"));
    var replay = try file.Store.init(allocator, io, tmp.dir, "fresh.json", .{});
    try replay.close();
    const after = try read(tmp.dir, "fresh.json");
    defer allocator.free(after);
    try testing.expectEqualSlices(u8, before, after);
}

test "file store recovers complete journal calls and trims only the incomplete tail before append" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    try tmp.dir.writeFile(io, .{ .sub_path = "f.journal", .data = line ++ "{\"index\":1,\"incomplete\":\"\xe2\x82" });
    var store = try file.Store.init(allocator, io, tmp.dir, "f", .{});
    try assertCount(tmp.dir, "f", 1);
    try store.append(call(input.value));
    const intact = try read(tmp.dir, "f.journal");
    defer allocator.free(intact);
    try testing.expect(std.mem.startsWith(u8, intact, line ++ "{\"index\":1,\"call\":"));
    try testing.expect(std.mem.find(u8, intact, "incomplete") == null);
    try store.flush();
    try assertCount(tmp.dir, "f", 2);
    try store.close();
}

test "partial writes retain the previous base and are recoverable under a new writer" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = base });
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    const Fail = struct {
        fn write(_: ?*anyopaque, io_dep: Io, fd: File, bytes: []const u8, offset: u64) fs.Error!void {
            fd.writePositionalAll(io_dep, bytes[0..@min(19, bytes.len)], offset) catch return error.FixtureWriteFailed;
            return error.FixtureWriteFailed;
        }
    };
    var failed = try file.Store.init(allocator, io, tmp.dir, "f", .{ .operations = .{ .write = Fail.write } });
    try testing.expectError(error.FixtureCommitUncertain, failed.append(call(input.value)));
    try absent(tmp.dir, "f.lock");
    try assertCount(tmp.dir, "f", 1);
    var recovered = try file.Store.init(allocator, io, tmp.dir, "f", .{});
    try recovered.append(call(input.value));
    try recovered.close();
    try assertCount(tmp.dir, "f", 2);
    try failed.close();
}

test "failed checkpoint and failed postpublication sync retain a decodable journal" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = base });
    const Fault = struct {
        fail_move: bool = true,
        fail_sync: bool = false,

        fn move(context: ?*anyopaque, io_dep: Io, from: Dir, source: []const u8, to: Dir, target: []const u8, kind: file.Store.Move) fs.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const publishing = std.mem.eql(u8, source, "fixture.tmp");
            if (publishing and self.fail_move) return error.FixtureWriteFailed;
            try (file.Store.Operations{}).move(null, io_dep, from, source, to, target, kind);
            if (publishing) self.fail_sync = true;
        }

        fn sync(context: ?*anyopaque, io_dep: Io, directory: Dir) fs.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.fail_sync) {
                self.fail_sync = false;
                return error.FixtureWriteFailed;
            }
            return (file.Store.Operations{}).sync(null, io_dep, directory);
        }
    };
    var fault: Fault = .{};
    var store = try file.Store.init(allocator, io, tmp.dir, "f", .{ .operations = .{ .context = &fault, .move = Fault.move, .sync = Fault.sync } });
    try store.append(call(input.value));
    try testing.expectError(error.FixtureWriteFailed, store.flush());
    try absent(tmp.dir, "f.lock");
    try assertCount(tmp.dir, "f", 2);
    const preserved = try read(tmp.dir, "f");
    defer allocator.free(preserved);
    try testing.expectEqualStrings(base, preserved);
    fault.fail_move = false;
    try store.append(call(input.value));
    try testing.expectError(error.FixtureCommitUncertain, store.flush());
    try absent(tmp.dir, "f.lock");
    try assertCount(tmp.dir, "f", 3);
    try store.close();
}

test "checkpoint exchange rolls an unexpected raced fixture back without deleting the journal" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = base });
    const raced = "{\"calls\":[],\"external\":true}";
    const Race = struct {
        active: bool = true,
        fn move(context: ?*anyopaque, io_dep: Io, from: Dir, source: []const u8, to: Dir, target: []const u8, kind: file.Store.Move) fs.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.active and kind == .exchange) {
                to.writeFile(io_dep, .{ .sub_path = target, .data = raced }) catch return error.FixtureWriteFailed;
                self.active = false;
            }
            return (file.Store.Operations{}).move(null, io_dep, from, source, to, target, kind);
        }
    };
    var race: Race = .{};
    var store = try file.Store.init(allocator, io, tmp.dir, "f", .{ .operations = .{ .context = &race, .move = Race.move } });
    try store.append(call(input.value));
    try testing.expectError(error.FixtureChanged, store.flush());
    const retained = try read(tmp.dir, "f");
    defer allocator.free(retained);
    try testing.expectEqualStrings(raced, retained);
    _ = try tmp.dir.statFile(io, "f.journal", .{});
    try absent(tmp.dir, "f.lock");
    try store.close();
}

test "allocation failures during append do not strand a fixture writer lock" {
    if (comptime !native) return error.SkipZigTest;
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer input.deinit();
    const Fault = struct {
        fn write(_: ?*anyopaque, _: Io, _: File, _: []const u8, _: u64) fs.Error!void {
            return error.FixtureWriteFailed;
        }

        fn attempt(gpa: std.mem.Allocator, request_value: std.json.Value) !void {
            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json", .data = base });
            var store = try file.Store.init(gpa, io, tmp.dir, "fixture.json", .{ .operations = .{ .write = write } });
            store.append(call(request_value)) catch |err| {
                try absent(tmp.dir, "fixture.json.lock");
                try store.close();
                if (err == error.FixtureCommitUncertain) return;
                return err;
            };
            return error.UnexpectedAppend;
        }
    };
    try testing.checkAllAllocationFailures(allocator, Fault.attempt, .{input.value});
}
