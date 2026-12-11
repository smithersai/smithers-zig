const std = @import("std");
const sh = @import("../sh_headless.zig");
const database = @import("../database.zig");
const crypto = @import("../crypto.zig");
const calendar = @import("../triggers/calendar.zig");

const model = sh.protocol;
const receipts = sh.receipt;
const identity = sh.identity;
const Allocator = std.mem.Allocator;
const check = std.testing.expect;
const equal = std.testing.expectEqual;
const strings = std.testing.expectEqualStrings;

const repo = "{\"org\":\"owner\",\"repo\":\"demo\",\"defaultBranch\":\"main\"}";
const blocked_repo = "{\"org\":\"owner\",\"repo\":\"blocked\",\"defaultBranch\":\"main\"}";
const lease = "{\"driver\":null,\"viewers\":[],\"acquiredAt\":null}";
const stored_local = "{\"sandboxId\":\"stop\",\"operationId\":\"op-one\",\"checkpointKind\":\"local\",\"checkpointId\":\"local:stub\",\"computeStopped\":true}";

fn sandbox(comptime id: []const u8, comptime user: []const u8, comptime repository: []const u8, comptime status: []const u8, comptime main: bool) []const u8 {
    return "{\"id\":\"" ++ id ++ "\",\"kind\":\"" ++ (if (std.mem.eql(u8, repository, "null")) "empty" else "repo") ++
        "\",\"repo\":" ++ repository ++ ",\"branch\":\"main\",\"isMain\":" ++ (if (main) "true" else "false") ++
        ",\"parentSandboxId\":null,\"ownerId\":\"" ++ user ++ "\",\"ownerLogin\":\"actor\",\"status\":\"" ++ status ++
        "\",\"headCommit\":null,\"commits\":[],\"lease\":" ++ lease ++ ",\"createdAt\":10,\"updatedAt\":20" ++
        (if (std.mem.eql(u8, id, "stop")) ",\"stopOperationId\":\"op-one\"" else "") ++ "}";
}

fn changeset(comptime id: []const u8, comptime repository: []const u8, comptime index: []const u8) []const u8 {
    return "{\"id\":\"" ++ id ++ "\",\"repo\":" ++ repository ++ ",\"sandboxId\":\"fork\",\"branch\":\"review\",\"baseBranch\":\"main\"," ++
        "\"parentChangesetId\":null,\"requestParentChangesetId\":null,\"title\":\"inert review\",\"status\":\"open\",\"commits\":[]," ++
        "\"authorId\":\"actor\",\"authorLogin\":\"actor\",\"stackIndex\":" ++ index ++ ",\"createdAt\":10,\"mergedAt\":null}";
}

const Fixture = struct {
    principal: sh.Session = .anonymous,
    unhealthy: bool = false,
    foreign_changeset: bool = false,
    probes: usize = 0,
    roster_reads: usize = 0,
    usage_reads: usize = 0,
    changeset_reads: usize = 0,
    receipt_reads: usize = 0,

    const records: []const []const u8 = &.{
        sandbox("private", "other", "null", "ready", false),
        sandbox("mine", "actor", "null", "ready", false),
        sandbox("fork", "actor", repo, "ready", false),
        sandbox("main", "actor", repo, "ready", true),
        sandbox("unlisted", "actor", blocked_repo, "ready", false),
        sandbox("recover", "other", repo, "recovery-required", false),
        sandbox("stop", "actor", repo, "stopped", false),
        sandbox("pending", "actor", repo, "stopping", false),
    };
    const person: model.User = .{ .id = "actor", .login = "actor", .avatarUrl = "", .role = .user };
    const approved_changesets: []const []const u8 = &.{ changeset("second", repo, "1"), changeset("first", repo, "0") };
    const foreign_changesets: []const []const u8 = &.{changeset("bad", blocked_repo, "1")};

    fn auth(context: ?*anyopaque, _: Allocator, _: std.Io, _: ?*const anyopaque) model.HostError!sh.Session {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        return self.principal;
    }

    fn allow(_: ?*anyopaque, _: std.Io, _: model.User, key: []const u8) model.StoreError!bool {
        return model.equal(key, "owner/demo");
    }

    fn now(_: ?*anyopaque, _: std.Io) std.Io.Cancelable!i64 {
        return calendar.civilDay(2026, 12, 11) * 86_400_000;
    }

    fn probe(context: *const anyopaque, _: std.Io) model.StoreError!void {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.probes += 1;
        if (self.unhealthy) return error.Unavailable;
    }

    fn find(_: *const anyopaque, _: Allocator, _: std.Io, id: []const u8) model.StoreError!?[]const u8 {
        if (model.equal(id, "stop")) return records[6];
        if (model.equal(id, "main")) return records[3];
        if (model.equal(id, "private")) return records[0];
        if (model.equal(id, "recover")) return records[5];
        return null;
    }

    fn list(context: *const anyopaque, _: Allocator, _: std.Io) model.StoreError![]const []const u8 {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.roster_reads += 1;
        return records;
    }

    fn listChanges(context: *const anyopaque, _: Allocator, _: std.Io, key: []const u8) model.StoreError![]const []const u8 {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.changeset_reads += 1;
        if (!model.equal(key, "owner/demo")) return error.Corrupt;
        return if (self.foreign_changeset) foreign_changesets else approved_changesets;
    }

    fn usage(context: *const anyopaque, _: std.Io, user: []const u8, day: []const u8) model.StoreError!sh.store.Usage {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.usage_reads += 1;
        if (!model.equal(user, "actor") or !model.equal(day, "2026-12-11")) return error.Corrupt;
        return .{ .forksToday = 2, .computeMinutesToday = 11 };
    }

    fn stop(context: *const anyopaque, _: Allocator, _: std.Io, operation: []const u8) model.StoreError!?[]const u8 {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.receipt_reads += 1;
        if (!model.equal(operation, "op-one")) return error.Corrupt;
        return stored_local;
    }

    fn reader(self: *Fixture) sh.Reader {
        return .{
            .storage = .{ .context = self, .probe = probe, .sandbox = find, .sandboxes = list, .changesets = listChanges, .usage = usage, .stop_receipt = stop },
            .auth = .{ .context = self, .dev_login = true, .lookup = auth },
            .authorize = .{ .context = null, .repository = allow },
            .clock = .{ .now_ms = now },
        };
    }
};

test "sh health and session preserve anonymous, unavailable and signed-in states" {
    var fixture: Fixture = .{};
    var reader = fixture.reader();
    const io = std.testing.io;
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    try strings("smithers-sh", (try reader.health(io)).ok.service);
    fixture.unhealthy = true;
    try equal(@as(u16, 503), (try reader.health(io)).fail.status());
    try equal(@as(usize, 2), fixture.probes);
    try equal(@as(usize, 0), fixture.roster_reads);
    const visitor = (try reader.session(&output, io, null)).ok;
    try check(!visitor.authenticated and visitor.user == null and visitor.quota == null);
    try equal(.dev, visitor.authMode);
    reader.auth.dev_login = false;
    try strings("auth_not_configured", (try reader.session(&output, io, null)).fail.HubTransportError.code.?);
    fixture.principal = .unavailable;
    try strings("session_unavailable", (try reader.session(&output, io, null)).fail.HubTransportError.code.?);
    try equal(@as(u16, 503), (try reader.sandbox(&output, io, null, "private")).fail.status());
    fixture.principal = .{ .signed_in = Fixture.person };
    reader.auth.github = true;
    const session = (try reader.session(&output, io, null)).ok;
    try check(session.authenticated);
    try equal(.github, session.authMode);
    try strings("actor", session.user.?.id);
    try equal(@as(u64, 3), session.quota.?.activeSandboxes);
    try equal(@as(u64, 2), session.quota.?.forksToday);
    try equal(@as(u64, 11), session.quota.?.computeMinutesToday);
    try check(!session.quota.?.unlimited);
    const bytes = try std.json.Stringify.valueAlloc(output.allocator(), session, .{});
    try check(std.mem.indexOf(u8, bytes, "personId") == null);
}

test "sh roster, changesets and durable stop reads enforce principal and repository boundaries" {
    var fixture: Fixture = .{ .principal = .{ .signed_in = Fixture.person } };
    const reader = fixture.reader();
    const io = std.testing.io;
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const visible = (try reader.sandboxes(&output, io, null, .{})).ok;
    try equal(@as(usize, 4), visible.sandboxes.len);
    try strings("main", visible.sandboxes[0].id);
    try equal(@as(u64, 3), visible.quota.activeSandboxes);
    const repo_only = (try reader.sandboxes(&output, io, null, .{ .org = " OWNER ", .repo = "demo.git" })).ok;
    try equal(@as(usize, 3), repo_only.sandboxes.len);
    try equal(.ForbiddenError, std.meta.activeTag((try reader.sandbox(&output, io, null, "private")).fail));
    try equal(.ForbiddenError, std.meta.activeTag((try reader.sandbox(&output, io, null, "recover")).fail));
    try equal(.SandboxNotFoundError, std.meta.activeTag((try reader.sandbox(&output, io, null, "missing")).fail));
    try equal(.ForbiddenError, std.meta.activeTag((try reader.changesets(&output, io, null, "owner", "blocked")).fail));
    try equal(@as(usize, 0), fixture.changeset_reads);
    const changes = (try reader.changesets(&output, io, null, "OWNER", "demo.git")).ok;
    try strings("first", changes.changesets[0].id);
    try strings("second", changes.changesets[1].id);
    try equal(.null, changes.changesets[0].requestParentChangesetId);
    fixture.foreign_changeset = true;
    try equal(@as(u16, 503), (try reader.changesets(&output, io, null, "owner", "demo")).fail.status());
    try equal(.ForbiddenError, std.meta.activeTag((try reader.stopStatus(&output, io, null, "main")).fail));
    try equal(@as(usize, 0), fixture.receipt_reads);
    const stop = (try reader.stopStatus(&output, io, null, "stop")).ok;
    try equal(.stopped, stop.status);
    try strings("op-one", stop.operationId.?);
    try strings("local:stub", stop.outcome.?.checkpoint.checkpointId);
    try equal(@as(usize, 1), fixture.receipt_reads);
}

test "sh stop codecs validate identity and exact local bytes while withholding draft fields" {
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const scratch = output.allocator();
    const manifest = "{\"version\":1,\"sandboxId\":\"stop\",\"operationId\":\"op-one\",\"entries\":[{\"path\":\"inert/fixture\",\"kind\":\"dir\",\"mode\":493,\"size\":0}]}";
    const digest = try crypto.Digest.standard.digest(manifest);
    const raw = try std.fmt.allocPrint(scratch, "{{\"sandboxId\":\"stop\",\"operationId\":\"op-one\",\"checkpointKind\":\"local\",\"checkpointId\":\"local:{s}\",\"computeStopped\":true,\"draft\":\"inert/fixture\"}}", .{&digest});
    const stop = try receipts.decode(scratch, raw, "stop", "op-one");
    try receipts.verifyLocal(scratch, .standard, stop.checkpoint, manifest);
    try std.testing.expectError(error.CheckpointMismatch, receipts.verifyLocal(scratch, .standard, stop.checkpoint, manifest ++ " "));
    try std.testing.expectError(error.Corrupt, receipts.decode(scratch, raw, "unrelated", "op-one"));
    const rendered = try std.json.Stringify.valueAlloc(scratch, stop, .{});
    try check(std.mem.indexOf(u8, rendered, "inert/fixture") == null);
    const absent = "{\"sandboxId\":\"stop\",\"operationId\":\"op-one\",\"outcome\":\"compute-absent\",\"computeStopped\":true,\"absenceVerified\":true,\"checkpointAvailable\":false}";
    try equal(.absent, std.meta.activeTag(try receipts.decode(scratch, absent, "stop", "op-one")));
    try std.testing.expectError(error.Corrupt, receipts.decode(scratch, "{\"sandboxId\":\"stop\",\"operationId\":\"op-one\",\"outcome\":\"compute-absent\",\"computeStopped\":true,\"absenceVerified\":true,\"checkpointAvailable\":false,\"checkpointId\":null}", "stop", "op-one"));
    try std.testing.expectError(error.Corrupt, receipts.decode(scratch, "{\"sandboxId\":\"stop\",\"operationId\":\"op-one\",\"checkpointKind\":\"snapshot\",\"checkpointId\":\"id\",\"computeStopped\":true}", "stop", "op-one"));
}

test "sh SQL adapter reads existing sandbox, usage, changeset and stop journal rows" {
    const Mock = struct {
        calls: usize = 0,
        controls: usize = 0,

        fn control(context: *anyopaque, _: std.Io, _: database.Command) database.DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.controls += 1;
            return error.UnsupportedBackend;
        }

        fn execute(context: *anyopaque, _: Allocator, _: std.Io, sql: []const u8, args: []const database.Value, sink: ?database.RowSink) database.DatabaseError!u64 {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.calls += 1;
            const observer = sink orelse return error.Schema;
            if (model.equal(sql, "SELECT 1 FROM sandboxes LIMIT 1")) {
                try observer.row(observer.context, &.{.{ .name = "1", .value = .{ .integer = 1 } }});
            } else {
                const argument = args[0];
                if (argument != .text) return error.Schema;
                if (model.equal(argument.text, "actor")) {
                    if (!model.equal(args[1].text, "2026-12-11")) return error.Schema;
                    try observer.row(observer.context, &.{
                        .{ .name = "forks_today", .value = .{ .integer = 3 } },
                        .{ .name = "compute_minutes_today", .value = .{ .integer = 17 } },
                    });
                } else {
                    const value = if (model.equal(argument.text, "stop"))
                        Fixture.records[6]
                    else if (model.equal(argument.text, "owner/demo"))
                        changeset("first", repo, "0")
                    else if (model.equal(argument.text, "sandbox-stop/receipt/op-one"))
                        stored_local
                    else
                        return error.Schema;
                    try observer.row(observer.context, &.{.{ .name = "json", .value = .{ .text = value } }});
                }
            }
            return 0;
        }

        fn event(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
    };
    var mock: Mock = .{};
    const io = std.testing.io;
    var writer: database.DurableWriter = .{
        .client = .{ .context = &mock, .vtable = &.{ .control = Mock.control, .execute = Mock.execute }, .dialect = .sqlite, .read_only = true },
        .io = io,
        .allocator = std.testing.allocator,
        .observer = .{ .context = null, .event = Mock.event },
    };
    const sql: sh.store.Sql = .{ .writer = &writer };
    const service = sql.service();
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const arena = output.allocator();
    try service.probe(service.context, io);
    try strings(Fixture.records[6], (try service.sandbox(service.context, arena, io, "stop")).?);
    try equal(@as(usize, 1), (try service.changesets(service.context, arena, io, "owner/demo")).len);
    try strings(stored_local, (try service.stop_receipt(service.context, arena, io, "op-one")).?);
    try equal(@as(u64, 17), (try service.usage(service.context, io, "actor", "2026-12-11")).computeMinutesToday);
    try equal(@as(usize, 5), mock.calls);
    try equal(@as(usize, 0), mock.controls);
}

test "sh request UUID and pending changeset identity remain scoped across retry and settlement" {
    const Storage = struct {
        bytes: ?[]u8 = null,
        name: []const u8 = "smithers.sh.changeset-request.v1:person:sb%3Aone:Review%20%C3%A9",
        next: u8 = 1,

        fn random(context: ?*anyopaque, _: std.Io, out: *[16]u8) identity.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            out.* = @splat(self.next);
            self.next += 1;
        }

        fn get(context: ?*anyopaque, allocator: Allocator, _: std.Io, key: []const u8) identity.StorageError!?[]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!model.equal(self.name, key)) return null;
            const value = self.bytes orelse return null;
            return try allocator.dupe(u8, value);
        }

        fn swap(context: ?*anyopaque, _: std.Io, key: []const u8, expected: ?[]const u8, updated: ?[]const u8) identity.StorageError!bool {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!model.equal(self.name, key)) return error.Unavailable;
            if ((self.bytes == null) != (expected == null)) return false;
            if (expected) |previous| if (!model.equal(previous, self.bytes.?)) return false;
            const allocator = std.testing.allocator;
            const replacement = if (updated) |value| try allocator.dupe(u8, value) else null;
            if (self.bytes) |old| allocator.free(old);
            self.bytes = replacement;
            return true;
        }
    };
    var fixture: Storage = .{};
    defer if (fixture.bytes) |held| std.testing.allocator.free(held);
    const entropy: identity.Entropy = .{ .context = &fixture, .bytes = Storage.random };
    const journal: identity.Journal = .{ .context = &fixture, .get = Storage.get, .swap = Storage.swap };
    const io = std.testing.io;
    try strings("019D4D7B-6905-4AB8-BE46-6119550F6D3D", &(try identity.requestId(entropy, io, "019D4D7B-6905-4AB8-BE46-6119550F6D3D")));
    try strings("01010101-0101-4101-8101-010101010101", &(try identity.requestId(entropy, io, "inert-invalid-header")));
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const input: identity.Input = .{ .userId = "person", .sandboxId = "sb:one", .title = "Review é" };
    try strings(fixture.name, try identity.key(output.allocator(), input));
    const first = try identity.pending(&output, io, journal, entropy, input, null);
    const reopened = try identity.pending(&output, io, journal, entropy, input, null);
    try strings(first.requestId, reopened.requestId);
    const different = try identity.pending(&output, io, journal, entropy, .{ .userId = "other", .sandboxId = "sb:one", .title = "Review é" }, first);
    try check(!model.equal(first.requestId, different.requestId));
    try check(try identity.settle(std.testing.allocator, io, journal, first));
    const next = try identity.pending(&output, io, journal, entropy, input, null);
    try check(!model.equal(first.requestId, next.requestId));
    try check(!try identity.settle(std.testing.allocator, io, journal, first));
}
