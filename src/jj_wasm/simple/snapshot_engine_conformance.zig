// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("object.zig");
const commit = @import("commit.zig");
const operation = @import("op_store.zig");
const directory = @import("directory.zig");
const encode = @import("working_copy_encode.zig");
const simple = @import("../simple.zig");
const render = @import("../render.zig");
const engine = @import("snapshot_engine.zig");
const before_index = @import("snapshot_index_fixture.zig");
const golden = @import("repository_golden.zig");

const wire = @import("../../jj_wasm.zig");
const snapshot_op = @import("snapshot_operation.zig");
const WireFixture = struct {
    selected: snapshot_op.Metadata,
    snapshots: usize = 0,

    fn admit(_: ?*anyopaque, _: std.Io, request: wire.Request) wire.HostError!bool {
        return std.mem.eql(u8, request.root, "/fixture");
    }

    fn clock(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io) wire.HostError!snapshot_op.Metadata {
        const fixture: *WireFixture = @ptrCast(@alignCast(context.?));
        fixture.snapshots += 1;
        return fixture.selected;
    }

    fn delegate(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: wire.Request) wire.HostError!wire.Result {
        return .{ .err = .{ .code = .unknown, .message = "injected repository" } };
    }
};

test "native snapshot from a pinned WASI repository reproduces operation and commit identities" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const Study = struct { previous: []const [3][]const u8, next: []const [3][]const u8 };
    var records = try std.json.parseFromSlice(Study, allocator, @embedFile("snapshot_operation_oracle.json"), .{ .ignore_unknown_fields = true });
    defer records.deinit();
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    try fixture.dir.createDirPath(io, ".jj");
    const metadata = try fixture.dir.openDir(io, ".jj", .{});
    defer metadata.close(io);
    const layout = simple.init_plan.embedded_posix;
    for (layout.directories) |name| try metadata.createDirPath(io, name);
    for (layout.type_files) |row| try metadata.writeFile(io, .{ .sub_path = row.path, .data = row.bytes });
    var prior: ?object.Id = null;
    var buffer: [512]u8 = undefined;
    for (records.value.previous) |row| {
        const path = if (std.mem.eql(u8, row[0], "operations")) found: {
            prior = try object.parseId(row[1]);
            break :found layout.operation_store;
        } else if (std.mem.eql(u8, row[0], "views")) layout.view_store else layout.commit_store;
        const folder = try metadata.openDir(io, path, .{});
        defer folder.close(io);
        try folder.writeFile(io, .{ .sub_path = row[1], .data = try std.fmt.hexToBytes(&buffer, row[2]) });
    }
    const old = prior orelse return error.TestUnexpectedResult;
    const head_names = try metadata.openDir(io, layout.operation_heads, .{});
    defer head_names.close(io);
    try head_names.writeFile(io, .{ .sub_path = &object.hex(old), .data = "" });
    const old_checkout = try encode.encodeCheckout(allocator, .{ .operation_id = old, .workspace_name = .default });
    defer allocator.free(old_checkout);
    try metadata.writeFile(io, .{ .sub_path = layout.checkout, .data = old_checkout });
    const old_tree = try encode.encodeTreeState(allocator, .{
        .root = .{ .tree_ids = &.{object.empty_tree}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{.root},
        .watchman_clock = null,
    });
    defer allocator.free(old_tree);
    try metadata.writeFile(io, .{ .sub_path = layout.tree_state, .data = old_tree });

    const links = try metadata.openDir(io, "repo/index/op_links", .{});
    defer links.close(io);
    try links.writeFile(io, .{ .sub_path = &object.hex(old), .data = try std.fmt.hexToBytes(&buffer, before_index.association) });
    const segments = try metadata.openDir(io, "repo/index/segments", .{});
    defer segments.close(io);
    try segments.writeFile(io, .{ .sub_path = before_index.segment_id, .data = try std.fmt.hexToBytes(&buffer, before_index.segment) });
    try fixture.dir.writeFile(io, .{ .sub_path = "notes.txt", .data = "alpha\n" });
    var expected_commit = try commit.decode(allocator, try std.fmt.hexToBytes(&buffer, records.value.next[0][2]));
    defer expected_commit.deinit();
    var expected_operation = try operation.decodeOperation(allocator, try std.fmt.hexToBytes(&buffer, records.value.next[1][2]));
    defer expected_operation.deinit();

    const repo = try metadata.openDir(io, "repo", .{});
    defer repo.close(io);
    const working_copy = try metadata.openDir(io, "working_copy", .{});
    defer working_copy.close(io);
    var reader = try directory.Reader.open(io, repo, .{});
    defer reader.deinit();
    const driver: engine.Snapshotter = .{
        .reader = &reader,
        .workspace = fixture.dir,
        .working_copy = working_copy,
        .digest = .standard,
    };
    const op_metadata = expected_operation.value.metadata;
    const injected = snapshot_op.Metadata{
        .committer = expected_commit.value.committer,
        .start_time = op_metadata.start_time,
        .end_time = op_metadata.end_time,
        .hostname = op_metadata.hostname,
        .username = op_metadata.username,
    };
    const changed = try driver.snapshot(allocator, injected);
    try std.testing.expectEqual(try object.parseId(golden.commit_id), changed.commit_id);
    try std.testing.expectEqual(try object.parseId(golden.operation_id), changed.operation_id);
    try std.testing.expectEqualStrings(golden.change_id, &changed.change_id);
    const link = try reader.readIndexLink(allocator, changed.operation_id);
    defer allocator.free(link);
    try std.testing.expectEqualSlices(u8, try std.fmt.hexToBytes(&buffer, golden.association), link);
    try std.testing.expectEqual(changed, try driver.snapshot(allocator, injected));
    const archive: simple.Archive = .{ .reader = &reader };
    try std.testing.expectEqual(changed.operation_id, try archive.soleHead(allocator));
    var status = try archive.statusAt(allocator, changed.operation_id, "default");
    defer status.deinit();
    const text = try render.status(allocator, status.status.changes, &status.change_id);
    defer allocator.free(text);
    try std.testing.expectEqualStrings(golden.status, text);

    var clock: WireFixture = .{ .selected = injected };
    var binding: simple.native_engine.Binding = .{
        .root = "/fixture",
        .workspace = "default",
        .snapshots = driver,
        .clock = .{ .context = &clock, .metadata = WireFixture.clock },
        .repository = .{ .context = null, .apply = WireFixture.delegate },
    };
    const call: wire.Call = .{ .authority = .{ .context = null, .admit = WireFixture.admit }, .engine = binding.service() };
    const root_reference = comptime object.hex(object.root_commit);
    const cases = [_]struct { raw: []const u8, key: []const u8, value: []const u8 }{
        .{ .raw = "{\"op\":\"snapshot\",\"root\":\"/fixture\"}", .key = "commitId", .value = golden.commit_id },
        .{ .raw = "{\"op\":\"status\",\"root\":\"/fixture\"}", .key = "status", .value = golden.status },
        .{
            .raw = "{\"op\":\"diff\",\"root\":\"/fixture\",\"from\":\"" ++ &root_reference ++ "\",\"to\":\"@\"}",
            .key = "diff",
            .value = golden.patch,
        },
    };
    for (cases) |case| {
        const reply = try call.callJson(allocator, io, case.raw);
        defer allocator.free(reply);
        var decoded = try std.json.parseFromSlice(std.json.Value, allocator, reply, .{});
        defer decoded.deinit();
        const result = decoded.value.object.get("ok") orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(case.value, result.object.get(case.key).?.string);
    }
    const refusal = try call.callJson(allocator, io, "{\"op\":\"diff\",\"root\":\"/fixture\",\"from\":\"!missing\",\"to\":\"@\"}");
    defer allocator.free(refusal);
    try std.testing.expect(std.mem.containsAtLeast(u8, refusal, 1, "\"code\":\"invalid_ref\""));
    const delegated = try call.callJson(allocator, io, "{\"op\":\"init\",\"root\":\"/fixture\"}");
    defer allocator.free(delegated);
    try std.testing.expect(std.mem.containsAtLeast(u8, delegated, 1, "injected repository"));
    try std.testing.expectEqual(@as(usize, 4), clock.snapshots);
}

test "native root reactor initializes and snapshots one fresh preopened workspace" {
    const Fixture = struct {
        fn allow(_: ?*anyopaque, _: std.Io, _: wire.Request) wire.HostError!bool {
            return true;
        }

        fn seed(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io) wire.HostError!simple.init_plan.Input {
            return .{
                .change_id = @splat(0xef),
                .signature = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 300 } },
                .operation = .{
                    .start_time = .{ .millis_since_epoch = 300 },
                    .end_time = .{ .millis_since_epoch = 301 },
                    .hostname = "flows",
                    .username = "flows",
                },
            };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    var clock: WireFixture = .{ .selected = .{
        .committer = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 500 } },
        .start_time = .{ .millis_since_epoch = 500 },
        .end_time = .{ .millis_since_epoch = 501 },
        .hostname = "flows",
        .username = "flows",
    } };
    var root: simple.native_engine.Root = .{
        .io = io,
        .path = "/fixture",
        .workspace = fixture.dir,
        .digest = .standard,
        .clock = .{ .context = &clock, .metadata = WireFixture.clock },
        .initialize = .{ .context = null, .input = Fixture.seed },
        .repository = .{ .context = null, .apply = WireFixture.delegate },
    };
    const call: wire.Call = .{ .authority = .{ .context = null, .admit = Fixture.allow }, .engine = root.service() };
    const invalid = try call.callJson(allocator, io, "{\"op\":\"init\",\"root\":\"/elsewhere\"}");
    defer allocator.free(invalid);
    try std.testing.expect(std.mem.containsAtLeast(u8, invalid, 1, "repository binding unavailable"));
    try std.testing.expectError(error.FileNotFound, fixture.dir.statFile(io, ".jj", .{}));
    for (0..2) |_| {
        const initialized = try call.callJson(allocator, io, "{\"op\":\"init\",\"root\":\"/fixture\"}");
        defer allocator.free(initialized);
        try std.testing.expectEqualStrings("{\"ok\":{}}", initialized);
    }
    try fixture.dir.writeFile(io, .{ .sub_path = "native.txt", .data = "new\n" });
    const status = try call.callJson(allocator, io, "{\"op\":\"status\",\"root\":\"/fixture\"}");
    defer allocator.free(status);
    try std.testing.expect(std.mem.containsAtLeast(u8, status, 1, "A native.txt"));
    const again = try call.callJson(allocator, io, "{\"op\":\"status\",\"root\":\"/fixture\"}");
    defer allocator.free(again);
    try std.testing.expectEqualStrings(status, again);

    const capture_request = "{\"op\":\"snapshot\",\"root\":\"/fixture\"}";
    const alpha = try call.callJson(allocator, io, capture_request);
    defer allocator.free(alpha);
    var first = try std.json.parseFromSlice(std.json.Value, allocator, alpha, .{});
    defer first.deinit();
    const first_result = first.value.object.get("ok") orelse return error.TestUnexpectedResult;
    const first_commit = first_result.object.get("commitId").?.string;
    try fixture.dir.writeFile(io, .{ .sub_path = "native.txt", .data = "beta\n" });
    const beta = try call.callJson(allocator, io, capture_request);
    defer allocator.free(beta);
    var second = try std.json.parseFromSlice(std.json.Value, allocator, beta, .{});
    defer second.deinit();
    const second_result = second.value.object.get("ok") orelse return error.TestUnexpectedResult;
    const second_operation = second_result.object.get("operationId").?.string;

    const restore_request = try std.json.Stringify.valueAlloc(allocator, .{ .op = "restore", .root = "/fixture", .changeId = first_commit }, .{});
    defer allocator.free(restore_request);
    const restored = try call.callJson(allocator, io, restore_request);
    defer allocator.free(restored);
    try std.testing.expectEqualStrings("{\"ok\":{}}", restored);
    const first_bytes = try fixture.dir.readFileAlloc(io, "native.txt", allocator, .limited(64));
    defer allocator.free(first_bytes);
    try std.testing.expectEqualStrings("new\n", first_bytes);

    const operation_request = try std.json.Stringify.valueAlloc(allocator, .{ .op = "opRestore", .root = "/fixture", .operationId = second_operation }, .{});
    defer allocator.free(operation_request);
    const rewound = try call.callJson(allocator, io, operation_request);
    defer allocator.free(rewound);
    try std.testing.expectEqualStrings("{\"ok\":{}}", rewound);
    const second_bytes = try fixture.dir.readFileAlloc(io, "native.txt", allocator, .limited(64));
    defer allocator.free(second_bytes);
    try std.testing.expectEqualStrings("beta\n", second_bytes);

    var fault: CheckoutFault = .{};
    root.checkout_rename = .{ .context = &fault, .rename = CheckoutFault.rename };
    root.checkout_sync = .{ .context = &fault, .sync = CheckoutFault.sync };
    const interrupted = try call.callJson(allocator, io, restore_request);
    defer allocator.free(interrupted);
    try std.testing.expect(fault.failed);
    try std.testing.expect(std.mem.startsWith(u8, interrupted, "{\"err\":"));
    _ = try fixture.dir.statFile(io, ".jj/working_copy/smithers-checkout-intent.v1", .{ .follow_symlinks = false });
    const finished = try call.callJson(allocator, io, "{\"op\":\"status\",\"root\":\"/fixture\"}");
    defer allocator.free(finished);
    try std.testing.expect(std.mem.startsWith(u8, finished, "{\"ok\":"));
    try std.testing.expectError(error.FileNotFound, fixture.dir.statFile(io, ".jj/working_copy/smithers-checkout-intent.v1", .{ .follow_symlinks = false }));
    const recovered = try fixture.dir.readFileAlloc(io, "native.txt", allocator, .limited(64));
    defer allocator.free(recovered);
    try std.testing.expectEqualStrings("new\n", recovered);

    const missing = try call.callJson(allocator, io, "{\"op\":\"workspaceForget\",\"root\":\"/fixture\",\"name\":\"absent\"}");
    defer allocator.free(missing);
    try std.testing.expectEqualStrings("{\"ok\":{}}", missing);
    const own = try call.callJson(allocator, io, "{\"op\":\"workspaceForget\",\"root\":\"/fixture\",\"name\":\"default\"}");
    defer allocator.free(own);
    try std.testing.expect(std.mem.containsAtLeast(u8, own, 1, "forgetting it would leave no working copy"));
}

test "native root reactor recovers workspace addition and reattaches a forgotten linked workspace" {
    if (comptime @import("builtin").os.tag != .linux and @import("builtin").os.tag != .macos) return error.SkipZigTest;
    const Harness = struct {
        const Io = std.Io;
        const Allocator = std.mem.Allocator;
        const signature: commit.Signature = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 300 } };
        const timing: simple.init_plan.OperationTiming = .{
            .start_time = .{ .millis_since_epoch = 300 },
            .end_time = .{ .millis_since_epoch = 301 },
            .hostname = "flows",
            .username = "flows",
        };
        source: Io.Dir,
        dest: Io.Dir,
        path: []const u8,
        grants: usize = 0,
        issued: usize = 0,
        failed: bool = false,

        fn initial(_: ?*anyopaque, _: Allocator, _: Io) wire.HostError!simple.init_plan.Input {
            return .{ .change_id = @splat(55), .signature = signature, .operation = timing };
        }

        fn seeds(context: ?*anyopaque, _: Allocator, _: Io) wire.HostError!simple.workspace_add_engine.Seeds {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            harness.issued += 1;
            return .{
                .registration = .{ .change_id = @splat(56), .signature = signature, .timing = timing },
                .initial = .{ .change_id = @splat(57), .signature = signature, .timing = timing },
            };
        }

        fn grant(context: ?*anyopaque, _: Allocator, io: Io, path: []const u8) wire.HostError!?Io.Dir {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            harness.grants += 1;
            if (!std.mem.eql(u8, path, harness.path)) return null;
            return harness.dest.openDir(io, ".", .{}) catch |err| switch (err) {
                error.Canceled => error.Canceled,
                else => null,
            };
        }

        fn linked(context: ?*anyopaque, _: Allocator, io: Io, candidate: simple.workspace_open.LinkedCandidate) simple.workspace_open.ResolverError!Io.Dir {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, candidate.pointer, "../../source/.jj/repo")) return error.LinkedRepositoryDenied;
            return try harness.source.openDir(io, ".jj/repo", .{});
        }

        fn sync(context: ?*anyopaque, io: Io, dir: Io.Dir) Io.File.SyncError!void {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            if (!harness.failed) {
                if (dir.statFile(io, simple.workspace_add_intent.filename, .{ .follow_symlinks = false })) |_| {
                    harness.failed = true;
                    return error.InputOutput;
                } else |err| switch (err) {
                    error.FileNotFound => {},
                    error.Canceled => return error.Canceled,
                    else => return error.InputOutput,
                }
            }
            return (Io.File{ .handle = dir.handle, .flags = .{ .nonblocking = false } }).sync(io);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    try fixture.dir.createDirPath(io, "source");
    try fixture.dir.createDirPath(io, "lane");
    const source = try fixture.dir.openDir(io, "source", .{});
    defer source.close(io);
    const lane = try fixture.dir.openDir(io, "lane", .{});
    defer lane.close(io);
    var physical: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try lane.realPath(io, &physical);
    var harness: Harness = .{ .source = source, .dest = lane, .path = physical[0..len] };
    var clock: WireFixture = .{ .selected = .{
        .committer = Harness.signature,
        .start_time = Harness.timing.start_time,
        .end_time = Harness.timing.end_time,
        .hostname = Harness.timing.hostname,
        .username = Harness.timing.username,
    } };
    const access: simple.native_engine.WorkspaceAdd = .{
        .context = &harness,
        .destination = Harness.grant,
        .seeds = Harness.seeds,
        .options = .{ .sync = .{ .context = &harness, .directory = Harness.sync } },
    };
    var root: simple.native_engine.Root = .{
        .io = io,
        .path = "/fixture",
        .workspace = source,
        .digest = .standard,
        .clock = .{ .context = &clock, .metadata = WireFixture.clock },
        .initialize = .{ .context = null, .input = Harness.initial },
        .add_workspace = access,
        .repository = .{ .context = null, .apply = WireFixture.delegate },
    };
    const authority: wire.Authority = .{ .context = null, .admit = WireFixture.admit };
    const service: wire.Call = .{ .authority = authority, .engine = root.service() };
    const init = "{\"op\":\"init\",\"root\":\"/fixture\"}";
    const status = "{\"op\":\"status\",\"root\":\"/fixture\"}";
    const first = try service.callJson(allocator, io, init);
    defer allocator.free(first);
    try std.testing.expectEqualStrings("{\"ok\":{}}", first);
    try source.writeFile(io, .{ .sub_path = "source-only", .data = "fixture\n" });
    const denied = try service.callJson(allocator, io, "{\"op\":\"workspaceAdd\",\"root\":\"/fixture\",\"name\":\"lane\",\"path\":\"/denied\"}");
    defer allocator.free(denied);
    try std.testing.expect(std.mem.startsWith(u8, denied, "{\"err\":"));
    try std.testing.expectEqual(@as(usize, 0), clock.snapshots);
    const invalid = try service.callJson(allocator, io, "{\"op\":\"workspaceAdd\",\"root\":\"/fixture\",\"name\":\"lane\",\"path\":\"/fixture/.JJ/unsafe\"}");
    defer allocator.free(invalid);
    try std.testing.expect(std.mem.indexOf(u8, invalid, "invalid workspace destination") != null);
    try std.testing.expectEqual(@as(usize, 1), harness.grants);

    const request = try std.json.Stringify.valueAlloc(allocator, .{ .op = "workspaceAdd", .root = "/fixture", .name = "lane", .path = harness.path }, .{});
    defer allocator.free(request);
    const interrupted = try service.callJson(allocator, io, request);
    defer allocator.free(interrupted);
    try std.testing.expect(harness.failed);
    try std.testing.expect(std.mem.indexOf(u8, interrupted, "WorkspaceAddCommitUncertain") != null);
    root.add_workspace = null;
    const blocked = try service.callJson(allocator, io, status);
    defer allocator.free(blocked);
    try std.testing.expect(std.mem.indexOf(u8, blocked, "WorkspaceAddRecoveryRequired") != null);
    try std.testing.expectError(error.FileNotFound, lane.statFile(io, ".jj", .{ .follow_symlinks = false }));
    root.add_workspace = access;
    const resumed = try service.callJson(allocator, io, request);
    defer allocator.free(resumed);
    try std.testing.expectEqualStrings("{\"ok\":{}}", resumed);
    try std.testing.expectEqual(@as(usize, 1), harness.issued);
    try std.testing.expectError(error.FileNotFound, lane.statFile(io, "source-only", .{ .follow_symlinks = false }));
    const pointer = try lane.readFileAlloc(io, ".jj/repo", allocator, .limited(128));
    defer allocator.free(pointer);
    try std.testing.expectEqualStrings("../../source/.jj/repo", pointer);

    var linked_root = root;
    linked_root.workspace = lane;
    linked_root.workspace_name = "lane";
    linked_root.add_workspace = null;
    linked_root.linked = .{ .context = &harness, .resolve = Harness.linked };
    const linked: wire.Call = .{ .authority = authority, .engine = linked_root.service() };
    const existing = try linked.callJson(allocator, io, init);
    defer allocator.free(existing);
    try std.testing.expectEqualStrings("{\"ok\":{}}", existing);
    const earlier = try linked.callJson(allocator, io, "{\"op\":\"snapshot\",\"root\":\"/fixture\"}");
    defer allocator.free(earlier);
    var decoded = try std.json.parseFromSlice(std.json.Value, allocator, earlier, .{});
    defer decoded.deinit();
    const early_op = decoded.value.object.get("ok").?.object.get("operationId").?.string;
    try lane.writeFile(io, .{ .sub_path = "lane-only", .data = "lane\n" });
    const lane_status = try linked.callJson(allocator, io, status);
    defer allocator.free(lane_status);
    if (std.mem.indexOf(u8, lane_status, "A lane-only") == null)
        try std.testing.expectEqualStrings("status with A lane-only", lane_status);
    try std.testing.expect(std.mem.indexOf(u8, lane_status, "source-only") == null);
    const repeated = try service.callJson(allocator, io, request);
    defer allocator.free(repeated);
    try std.testing.expect(std.mem.indexOf(u8, repeated, "workspace 'lane' already exists") != null);

    const forgotten = try service.callJson(allocator, io, "{\"op\":\"workspaceForget\",\"root\":\"/fixture\",\"name\":\"lane\"}");
    defer allocator.free(forgotten);
    try std.testing.expectEqualStrings("{\"ok\":{}}", forgotten);
    const detached = try linked.callJson(allocator, io, status);
    defer allocator.free(detached);
    try std.testing.expect(std.mem.indexOf(u8, detached, "WorkspaceNotFound") != null);
    const reattach = try std.json.Stringify.valueAlloc(allocator, .{ .op = "opRestore", .root = "/fixture", .operationId = early_op }, .{});
    defer allocator.free(reattach);
    try lane.writeFile(io, .{ .sub_path = "lane-only", .data = "edited while forgotten\n" });
    const dirty = try linked.callJson(allocator, io, reattach);
    defer allocator.free(dirty);
    if (std.mem.indexOf(u8, dirty, "CheckoutPostimageMismatch") == null)
        try std.testing.expectEqualStrings("CheckoutPostimageMismatch", dirty);
    try std.testing.expectError(error.FileNotFound, lane.statFile(io, ".jj/working_copy/smithers-checkout-intent.v1", .{}));
    try lane.writeFile(io, .{ .sub_path = "lane-only", .data = "lane\n" });
    try lane.writeFile(io, .{ .sub_path = "unrelated", .data = "keep\n" });
    var failure: ReattachFault = .{};
    linked_root.snapshot_sync = .{ .context = &failure, .directorySync = ReattachFault.sync };
    const pending = try linked.callJson(allocator, io, reattach);
    defer allocator.free(pending);
    if (!failure.triggered) try std.testing.expectEqualStrings("interrupted after recording a checkout cursor", pending);
    try std.testing.expect(std.mem.startsWith(u8, pending, "{\"err\":"));
    _ = try lane.statFile(io, ".jj/working_copy/smithers-checkout-intent.v1", .{});
    const rejoined = try linked.callJson(allocator, io, status);
    defer allocator.free(rejoined);
    if (!std.mem.startsWith(u8, rejoined, "{\"ok\":")) try std.testing.expectEqualStrings("{\"ok\":...}", rejoined);
    try std.testing.expectError(error.FileNotFound, lane.statFile(io, "lane-only", .{}));
    try std.testing.expectError(error.FileNotFound, lane.statFile(io, ".jj/working_copy/smithers-checkout-intent.v1", .{}));
    const retained = try lane.readFileAlloc(io, "unrelated", allocator, .limited(32));
    defer allocator.free(retained);
    try std.testing.expectEqualStrings("keep\n", retained);
    _ = try source.statFile(io, "source-only", .{});
}

const ReattachFault = struct {
    const writer = @import("working_write.zig");
    triggered: bool = false,

    fn sync(context: ?*anyopaque, io: std.Io, dir: std.Io.Dir) writer.Error!void {
        const fault: *ReattachFault = @ptrCast(@alignCast(context.?));
        if (!fault.triggered) {
            if (dir.statFile(io, writer.checkout_intent_name, .{ .follow_symlinks = false })) |_| {
                fault.triggered = true;
                return error.SnapshotCommitUncertain;
            } else |err| switch (err) {
                error.FileNotFound => {},
                error.Canceled => return error.Canceled,
                else => return error.SnapshotCommitUncertain,
            }
        }
        try (writer.Sync{}).directorySync(null, io, dir);
    }
};

const CheckoutFault = struct {
    const ops = @import("checkout_apply.zig");
    exchanged: bool = false,
    failed: bool = false,

    fn rename(context: ?*anyopaque, io: std.Io, from: std.Io.Dir, old: []const u8, to: std.Io.Dir, new: []const u8, kind: ops.RenameKind) ops.RenameError!void {
        const fixture: *CheckoutFault = @ptrCast(@alignCast(context.?));
        try (ops.Rename{}).rename(null, io, from, old, to, new, kind);
        if (kind == .exchange) fixture.exchanged = true;
    }

    fn sync(context: ?*anyopaque, io: std.Io, dir: std.Io.Dir) ops.Error!void {
        const fixture: *CheckoutFault = @ptrCast(@alignCast(context.?));
        if (fixture.exchanged and !fixture.failed) {
            fixture.failed = true;
            return error.InputOutput;
        }
        try (ops.SyncDirectory{}).sync(null, io, dir);
    }
};
