//! Headless, authorized smithers-sh session and durable-state reads.
const std = @import("std");
const calendar = @import("triggers/calendar.zig");

pub const protocol = @import("sh_headless/protocol.zig");
pub const receipt = @import("sh_headless/receipt.zig");
pub const store = @import("sh_headless/store.zig");
pub const identity = @import("sh_headless/identity.zig");
pub const testing = struct {
    pub const sqliteConformance = @import("sh_headless/sqlite_conformance.zig").run;
};
pub const Result = protocol.Result;
pub const Health = protocol.Health;
pub const SessionInfo = protocol.SessionInfo;

const Allocator = protocol.Allocator;
const Arena = std.heap.ArenaAllocator;
const HostError = protocol.HostError;
const Error = protocol.StoreError;
const User = protocol.User;
const Sandbox = protocol.Sandbox;
const QuotaUsage = protocol.QuotaUsage;

pub const Session = union(enum) { anonymous, signed_in: User, unavailable };
pub const Auth = struct {
    context: ?*anyopaque,
    chat_api: bool = false,
    github: bool = false,
    dev_login: bool = false,
    /// The host authenticates an opaque request context. No credential is
    /// serialized or used as durable session state by the read service.
    lookup: *const fn (?*anyopaque, Allocator, std.Io, ?*const anyopaque) HostError!Session,
};
pub const Authorizer = struct {
    context: ?*anyopaque,
    repository: *const fn (?*anyopaque, std.Io, User, []const u8) Error!bool,
    recovery: ?*const fn (?*anyopaque, std.Io, User, Sandbox) Error!bool = null,
};
pub const Clock = struct {
    context: ?*anyopaque = null,
    now_ms: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!i64,

    pub const real: Clock = .{ .now_ms = wall };
    fn wall(_: ?*anyopaque, io: std.Io) std.Io.Cancelable!i64 {
        try io.checkCancel();
        return std.Io.Clock.real.now(io).toMilliseconds();
    }
};
pub const SandboxFilter = struct { org: ?[]const u8 = null, repo: ?[]const u8 = null, kind: ?protocol.SandboxKind = null };
pub const Roster = struct { sandboxes: []const Sandbox, quota: QuotaUsage };
pub const SandboxView = struct { sandbox: Sandbox };
pub const Changesets = struct { changesets: []const protocol.Changeset };
pub const StopStatus = struct {
    sandboxId: []const u8,
    status: protocol.SandboxStatus,
    operationId: ?[]const u8,
    outcome: ?receipt.SandboxStopOutcome,
};

pub const Reader = struct {
    storage: store.Store,
    auth: Auth,
    authorize: Authorizer,
    clock: Clock,
    limits: protocol.QuotaLimits = .{},

    pub fn health(reader: Reader, io: std.Io) HostError!Result(Health) {
        reader.storage.probe(reader.storage.context, io) catch |err| return fromStorage(Health, err);
        return .{ .ok = .{} };
    }

    pub fn session(reader: Reader, output: *Arena, io: std.Io, request: ?*const anyopaque) HostError!Result(SessionInfo) {
        const result = try reader.auth.lookup(reader.auth.context, output.allocator(), io, request);
        const auth_mode: protocol.AuthMode = if (reader.auth.dev_login and !reader.auth.chat_api and !reader.auth.github) .dev else .github;
        switch (result) {
            .unavailable => return sessionUnavailable(SessionInfo),
            .anonymous => {
                if (!reader.auth.chat_api and !reader.auth.github and !reader.auth.dev_login) {
                    return .{ .fail = .{ .HubTransportError = .{ .code = "auth_not_configured", .status = 503, .message = "GitHub sign-in is unavailable." } } };
                }
                return .{ .ok = .{ .authenticated = false, .user = null, .quota = null, .authMode = auth_mode } };
            },
            .signed_in => |user| {
                if (!validUser(user)) return sessionUnavailable(SessionInfo);
                var scratch: Arena = .init(output.child_allocator);
                defer scratch.deinit();
                const all = reader.loadSandboxes(scratch.allocator(), io) catch |err| return fromStorage(SessionInfo, err);
                const quota = reader.buildQuota(scratch.allocator(), io, user, all) catch |err| return fromStorage(SessionInfo, err);
                return .{ .ok = .{ .authenticated = true, .user = user, .quota = quota, .authMode = auth_mode } };
            },
        }
    }

    pub fn sandboxes(reader: Reader, output: *Arena, io: std.Io, request: ?*const anyopaque, filter: SandboxFilter) HostError!Result(Roster) {
        const user = switch (try reader.required(output.allocator(), io, request)) {
            .ok => |caller| caller,
            .fail => |failure| return .{ .fail = failure },
        };
        var scratch: Arena = .init(output.child_allocator);
        defer scratch.deinit();
        const backing = reader.loadSandboxes(output.allocator(), io) catch |err| return fromStorage(Roster, err);
        const wanted = if (filter.org != null and filter.repo != null)
            protocol.slug(scratch.allocator(), filter.org.?, filter.repo.?) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return badRequest(Roster, "Invalid repository encoding."),
            }
        else
            null;
        var visible: std.ArrayList(Sandbox) = .empty;
        for (backing) |item| {
            if (item.status == .stopped) continue;
            if (filter.kind) |kind| if (kind != item.kind) continue;
            if (item.repo) |repository| {
                const repo_key = nativeSlug(scratch.allocator(), repository) catch |err| return fromStorage(Roster, err);
                if (wanted) |key| if (!protocol.equal(key, repo_key)) continue;
                const approved = reader.authorize.repository(reader.authorize.context, io, user, repo_key) catch |err| return fromStorage(Roster, err);
                if (!approved) continue;
            } else if (wanted != null or !ownsSandbox(user, item)) continue;
            const allowed = reader.recoveryAllowed(io, user, item) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => continue,
            };
            if (!allowed) continue;
            try visible.append(output.allocator(), item);
        }
        std.mem.sort(Sandbox, visible.items, {}, sandboxOrder);
        const quota = reader.buildQuota(scratch.allocator(), io, user, backing) catch |err| return fromStorage(Roster, err);
        return .{ .ok = .{ .sandboxes = try visible.toOwnedSlice(output.allocator()), .quota = quota } };
    }

    pub fn sandbox(reader: Reader, output: *Arena, io: std.Io, request: ?*const anyopaque, id: []const u8) HostError!Result(SandboxView) {
        const user = switch (try reader.required(output.allocator(), io, request)) {
            .ok => |caller| caller,
            .fail => |failure| return .{ .fail = failure },
        };
        const value = try reader.getSandbox(output.allocator(), io, user, id);
        return switch (value) {
            .ok => |found| .{ .ok = .{ .sandbox = found } },
            .fail => |failure| .{ .fail = failure },
        };
    }

    pub fn changesets(reader: Reader, output: *Arena, io: std.Io, request: ?*const anyopaque, org: []const u8, repo: []const u8) HostError!Result(Changesets) {
        const allocator = output.allocator();
        const user = switch (try reader.required(allocator, io, request)) {
            .ok => |caller| caller,
            .fail => |failure| return .{ .fail = failure },
        };
        const slug = protocol.slug(allocator, org, repo) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return badRequest(Changesets, "Invalid repository encoding."),
        };
        const approved = reader.authorize.repository(reader.authorize.context, io, user, slug) catch |err| return fromStorage(Changesets, err);
        if (!approved) return repositoryRefused(Changesets);
        var temporary: Arena = .init(output.child_allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        const raw = reader.storage.changesets(reader.storage.context, scratch, io, slug) catch |err| return fromStorage(Changesets, err);
        bound(raw) catch |err| return fromStorage(Changesets, err);
        const entries = try allocator.alloc(protocol.Changeset, raw.len);
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        for (raw, entries) |row, *entry| {
            try io.checkCancel();
            const parsed = protocol.decode(protocol.Changeset, allocator, row) catch |err| return fromStorage(Changesets, err);
            entry.* = parsed.value;
            if ((try seen.getOrPut(scratch, entry.id)).found_existing) return fromStorage(Changesets, error.Corrupt);
            const key = nativeSlug(scratch, entry.repo) catch |err| return fromStorage(Changesets, err);
            if (!protocol.equal(key, slug)) return fromStorage(Changesets, error.Corrupt);
        }
        std.mem.sort(protocol.Changeset, entries, {}, changesetOrder);
        return .{ .ok = .{ .changesets = entries } };
    }

    pub fn stopStatus(reader: Reader, output: *Arena, io: std.Io, request: ?*const anyopaque, id: []const u8) HostError!Result(StopStatus) {
        const allocator = output.allocator();
        const user = switch (try reader.required(allocator, io, request)) {
            .ok => |caller| caller,
            .fail => |failure| return .{ .fail = failure },
        };
        const admitted = try reader.getSandbox(allocator, io, user, id);
        const current = switch (admitted) {
            .ok => |item| item,
            .fail => |failure| return .{ .fail = failure },
        };
        if (!ownsSandbox(user, current)) return sandboxRefused(StopStatus);
        var view: StopStatus = .{ .sandboxId = current.id, .status = current.status, .operationId = current.stopOperationId, .outcome = null };
        const operation = current.stopOperationId orelse return .{ .ok = view };
        const raw = (reader.storage.stop_receipt(reader.storage.context, allocator, io, operation) catch |err| return fromStorage(StopStatus, err)) orelse return .{ .ok = view };
        view.outcome = receipt.decode(allocator, raw, current.id, operation) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return .{ .fail = .{ .HubTransportError = .{ .code = "stop_receipt_invalid", .status = 503, .message = "Stop is not confirmed. Retry Stop." } } },
        };
        if (current.status != .stopping and ((view.outcome.? == .checkpoint and current.status != .stopped) or
            (view.outcome.? == .absent and current.status != .@"recovery-required")))
            return fromStorage(StopStatus, error.Corrupt);
        return .{ .ok = view };
    }

    fn getSandbox(reader: Reader, allocator: Allocator, io: std.Io, user: User, id: []const u8) HostError!Result(Sandbox) {
        if (!protocol.validId(id)) return badRequest(Sandbox, "Invalid sandbox identifier encoding.");
        const raw = (reader.storage.sandbox(reader.storage.context, allocator, io, id) catch |err| return fromStorage(Sandbox, err)) orelse
            return .{ .fail = .{ .SandboxNotFoundError = .{ .sandboxId = try allocator.dupe(u8, id) } } };
        const doc = protocol.decode(Sandbox, allocator, raw) catch |err| return fromStorage(Sandbox, err);
        const item = doc.value;
        if (!protocol.equal(id, item.id)) return fromStorage(Sandbox, error.Corrupt);
        if (item.repo) |repo| {
            const key = nativeSlug(allocator, repo) catch |err| return fromStorage(Sandbox, err);
            const approved = reader.authorize.repository(reader.authorize.context, io, user, key) catch |err| return fromStorage(Sandbox, err);
            if (!approved) return repositoryRefused(Sandbox);
        } else if (!ownsSandbox(user, item)) return sandboxRefused(Sandbox);
        const recovery = reader.recoveryAllowed(io, user, item) catch |err| return fromStorage(Sandbox, err);
        if (!recovery) return sandboxRefused(Sandbox);
        return .{ .ok = item };
    }

    fn recoveryAllowed(reader: Reader, io: std.Io, user: User, item: Sandbox) Error!bool {
        if (item.status != .@"recovery-required") return true;
        if (reader.authorize.recovery) |check| return check(reader.authorize.context, io, user, item);
        return protocol.equal(item.ownerId, user.id);
    }

    fn required(reader: Reader, allocator: Allocator, io: std.Io, request: ?*const anyopaque) HostError!Result(User) {
        const found = try reader.auth.lookup(reader.auth.context, allocator, io, request);
        return switch (found) {
            .anonymous => .{ .fail = .{ .UnauthorizedError = .{ .message = "Sign in with GitHub to use sandboxes." } } },
            .unavailable => sessionUnavailable(User),
            .signed_in => |principal| if (validUser(principal)) .{ .ok = principal } else sessionUnavailable(User),
        };
    }

    fn loadSandboxes(reader: Reader, allocator: Allocator, io: std.Io) Error![]const Sandbox {
        const raw = try reader.storage.sandboxes(reader.storage.context, allocator, io);
        try bound(raw);
        const sandboxes_read = try allocator.alloc(Sandbox, raw.len);
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);
        for (raw, sandboxes_read) |item, *target| {
            try io.checkCancel();
            const parsed = try protocol.decode(Sandbox, allocator, item);
            target.* = parsed.value;
            if ((try seen.getOrPut(allocator, target.id)).found_existing) return error.Corrupt;
        }
        return sandboxes_read;
    }

    fn buildQuota(reader: Reader, arena: Allocator, io: std.Io, user: User, rows: []const Sandbox) Error!QuotaUsage {
        const now = try reader.clock.now_ms(reader.clock.context, io);
        const date = calendar.iso(arena, now) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Unavailable,
        };
        const separator = std.mem.indexOfScalar(u8, date, 'T') orelse return error.Unavailable;
        const usage = try reader.storage.usage(reader.storage.context, io, user.id, date[0..separator]);
        var active: u64 = 0;
        for (rows) |item| {
            if (!protocol.equal(item.ownerId, user.id) or item.isMain or item.status == .stopped or item.status == .@"recovery-required") continue;
            if (item.repo) |repository| {
                const key = try nativeSlug(arena, repository);
                if (!try reader.authorize.repository(reader.authorize.context, io, user, key)) continue;
            }
            active += 1;
        }
        return .{
            .activeSandboxes = active,
            .maxSandboxes = reader.limits.maxSandboxes,
            .forksToday = usage.forksToday,
            .maxForksPerDay = reader.limits.maxForksPerDay,
            .computeMinutesToday = usage.computeMinutesToday,
            .maxComputeMinutesPerDay = reader.limits.maxComputeMinutesPerDay,
            .unlimited = user.role == .maintainer,
        };
    }
};

fn nativeSlug(allocator: Allocator, repo: protocol.RepoRef) Error![]const u8 {
    return protocol.slug(allocator, repo.org, repo.repo) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Corrupt,
    };
}

fn bound(rows: []const []const u8) Error!void {
    if (rows.len > protocol.maximum_rows) return error.ResourceLimit;
    var bytes: usize = 0;
    for (rows) |row| {
        if (row.len > protocol.maximum_read_bytes - bytes) return error.ResourceLimit;
        bytes += row.len;
    }
}

fn validUser(user: User) bool {
    return protocol.validId(user.id) and protocol.validId(user.login);
}
fn ownsSandbox(user: User, item: Sandbox) bool {
    return user.role == .maintainer or (!item.isMain and protocol.equal(user.id, item.ownerId));
}
fn sandboxOrder(_: void, left: Sandbox, right: Sandbox) bool {
    if (left.isMain != right.isMain) return left.isMain;
    return left.updatedAt > right.updatedAt;
}
fn changesetOrder(_: void, left: protocol.Changeset, right: protocol.Changeset) bool {
    if (left.stackIndex != right.stackIndex) return left.stackIndex < right.stackIndex;
    return left.createdAt < right.createdAt;
}

fn sessionUnavailable(comptime T: type) Result(T) {
    return .{ .fail = .{ .HubTransportError = .{ .code = "session_unavailable", .status = 503, .message = "Could not check your account. Try again." } } };
}
fn repositoryRefused(comptime T: type) Result(T) {
    return .{ .fail = .{ .ForbiddenError = .{ .code = "repository_not_added", .message = "Repository not added." } } };
}
fn sandboxRefused(comptime T: type) Result(T) {
    return .{ .fail = .{ .ForbiddenError = .{ .code = "sandbox_read_only", .message = "Sandbox is unavailable." } } };
}
fn badRequest(comptime T: type, message: []const u8) Result(T) {
    return .{ .fail = .{ .bad_request = .{ .message = message } } };
}
fn fromStorage(comptime T: type, err: Error) HostError!Result(T) {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        else => .{ .fail = .{ .HubTransportError = .{ .code = "storage_unavailable", .status = 503, .message = "Stored shell state is unavailable." } } },
    };
}

test {
    _ = @import("sh_headless/conformance.zig");
}
