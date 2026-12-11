//! Shared read-side protocol of the pinned smithers-sh application.
const std = @import("std");
const json = @import("../rpc/json.zig");

pub const Allocator = std.mem.Allocator;
pub const HostError = Allocator.Error || std.Io.Cancelable;
pub const StoreError = HostError || error{ Unavailable, Corrupt, ResourceLimit };
pub const maximum_row_bytes = 1024 * 1024;
pub const maximum_rows = 4096;
pub const maximum_read_bytes = 32 * 1024 * 1024;
pub const maximum_receipt_bytes = 16 * 1024;
pub const Json = json.Json;

pub const PrincipalType = enum { human, agent };
pub const DriverPrincipal = struct { type: PrincipalType, id: []const u8, label: []const u8 };
pub const DriverLease = struct { driver: ?DriverPrincipal, viewers: []const DriverPrincipal, acquiredAt: ?f64 };
pub const UserRole = enum { maintainer, user };
pub const User = struct {
    id: []const u8,
    personId: ?[]const u8 = null,
    login: []const u8,
    avatarUrl: []const u8,
    role: UserRole,

    pub fn jsonStringify(user: User, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("id");
        try writer.write(user.id);
        if (user.personId) |person| {
            try writer.objectField("personId");
            try writer.write(person);
        }
        try writer.objectField("login");
        try writer.write(user.login);
        try writer.objectField("avatarUrl");
        try writer.write(user.avatarUrl);
        try writer.objectField("role");
        try writer.write(user.role);
        try writer.endObject();
    }
};
pub const QuotaUsage = struct {
    activeSandboxes: u64,
    maxSandboxes: u64,
    forksToday: u64,
    maxForksPerDay: u64,
    computeMinutesToday: u64,
    maxComputeMinutesPerDay: u64,
    unlimited: bool,
};
pub const QuotaLimits = struct { maxSandboxes: u64 = 2, maxForksPerDay: u64 = 5, maxComputeMinutesPerDay: u64 = 120 };
pub const AuthMode = enum { github, dev };
pub const SessionInfo = struct { authenticated: bool, user: ?User, quota: ?QuotaUsage, authMode: AuthMode };
pub const Health = struct { ok: bool = true, service: []const u8 = "smithers-sh" };
pub const RepoRef = struct { org: []const u8, repo: []const u8, defaultBranch: []const u8 };
pub const CommitInfo = struct { sha: []const u8, message: []const u8, author: []const u8, branch: []const u8, timestamp: f64 };
pub const SandboxKind = enum { empty, repo };
pub const SandboxStatus = enum { starting, ready, sleeping, stopping, stopped, @"recovery-required" };
pub const Sandbox = struct {
    id: []const u8,
    kind: SandboxKind,
    repo: ?RepoRef,
    branch: []const u8,
    isMain: bool,
    parentSandboxId: ?[]const u8,
    ownerId: []const u8,
    ownerLogin: []const u8,
    status: SandboxStatus,
    headCommit: ?CommitInfo,
    commits: []const CommitInfo,
    lease: DriverLease,
    createdAt: f64,
    updatedAt: f64,
    storageHeadCommitId: ?[]const u8 = null,
    storageReadError: ?enum { unavailable, forbidden } = null,
    stopOperationId: ?[]const u8 = null,

    pub fn jsonStringify(sandbox: Sandbox, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        inline for (@typeInfo(Sandbox).@"struct".field_names) |key| {
            const value = @field(sandbox, key);
            if (comptime std.mem.eql(u8, key, "storageHeadCommitId") or std.mem.eql(u8, key, "storageReadError") or std.mem.eql(u8, key, "stopOperationId")) {
                if (value) |field| {
                    try writer.objectField(key);
                    try writer.write(field);
                }
            } else {
                try writer.objectField(key);
                try writer.write(value);
            }
        }
        try writer.endObject();
    }

    pub fn runnable(sandbox: Sandbox) bool {
        return switch (sandbox.status) {
            .stopping, .stopped, .@"recovery-required" => false,
            else => true,
        };
    }
};
pub const ChangesetStatus = enum { capturing, open, merged, closed };
pub const ChangesetSnapshot = struct {
    snapshotId: []const u8,
    repoId: []const u8,
    sandboxId: []const u8,
    sourceRef: []const u8,
    baseCommitId: []const u8,
    headCommitId: []const u8,
    parentSnapshotId: ?[]const u8 = null,

    pub fn jsonStringify(snapshot: ChangesetSnapshot, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        inline for (@typeInfo(ChangesetSnapshot).@"struct".field_names) |key| {
            const value = @field(snapshot, key);
            if (comptime std.mem.eql(u8, key, "parentSnapshotId")) {
                if (value) |parent| {
                    try writer.objectField(key);
                    try writer.write(parent);
                }
            } else {
                try writer.objectField(key);
                try writer.write(value);
            }
        }
        try writer.endObject();
    }
};
pub const ChangesetLandReceipt = struct {
    operationId: []const u8,
    repoId: []const u8,
    snapshotId: []const u8,
    sandboxId: []const u8,
    baseCommitId: []const u8,
    headCommitId: []const u8,
    previousMainCommitId: []const u8,
    landedCommitId: []const u8,
    gitTreeOid: []const u8,
    manifestSha256: []const u8,
};
pub const Changeset = struct {
    id: []const u8,
    repo: RepoRef,
    sandboxId: []const u8,
    branch: []const u8,
    baseBranch: []const u8,
    parentChangesetId: ?[]const u8,
    requestParentChangesetId: Json = .null,
    title: []const u8,
    status: ChangesetStatus,
    commits: []const CommitInfo,
    authorId: []const u8,
    authorLogin: []const u8,
    stackIndex: u64,
    createdAt: f64,
    mergedAt: ?f64,
    storageSnapshot: ?ChangesetSnapshot = null,
    landReceipt: ?ChangesetLandReceipt = null,

    pub fn jsonStringify(changeset: Changeset, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        inline for (@typeInfo(Changeset).@"struct".field_names) |key| {
            const value = @field(changeset, key);
            if (comptime std.mem.eql(u8, key, "storageSnapshot") or std.mem.eql(u8, key, "landReceipt")) {
                if (value) |field| {
                    try writer.objectField(key);
                    try writer.write(field);
                }
            } else {
                try writer.objectField(key);
                try writer.write(value);
            }
        }
        try writer.endObject();
    }
};

pub const ForbiddenError = struct { code: []const u8, message: []const u8 };
pub const HubTransportError = struct { code: ?[]const u8 = null, status: ?u16 = null, retryAtMs: ?i64 = null, message: []const u8 };
pub const Failure = union(enum) {
    UnauthorizedError: struct { message: []const u8 },
    ForbiddenError: ForbiddenError,
    SandboxNotFoundError: struct { sandboxId: []const u8 },
    ChangesetNotFoundError: struct { changesetId: []const u8 },
    ChangesetConflictError: struct { message: []const u8 },
    HubTransportError: HubTransportError,
    bad_request: struct { message: []const u8 },

    pub fn status(fail: Failure) u16 {
        return switch (fail) {
            .UnauthorizedError => 401,
            .ForbiddenError => 403,
            .SandboxNotFoundError, .ChangesetNotFoundError => 404,
            .ChangesetConflictError => 409,
            .HubTransportError => |entry| entry.status orelse 502,
            .bad_request => 400,
        };
    }

    pub fn jsonStringify(fail: Failure, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (fail) {
            .UnauthorizedError => |entry| try writer.write(.{ .@"error" = "UnauthorizedError", .message = entry.message }),
            .ForbiddenError => |entry| try writer.write(.{ .@"error" = "ForbiddenError", .code = entry.code, .message = entry.message }),
            .SandboxNotFoundError => |entry| try writer.write(.{ .@"error" = "SandboxNotFoundError", .sandboxId = entry.sandboxId, .message = "Sandbox not found." }),
            .ChangesetNotFoundError => |entry| try writer.write(.{ .@"error" = "ChangesetNotFoundError", .changesetId = entry.changesetId, .message = "Changeset not found." }),
            .ChangesetConflictError => |entry| try writer.write(.{ .@"error" = "ChangesetConflictError", .message = entry.message }),
            .HubTransportError => |entry| try writer.write(.{ .@"error" = entry.code orelse "HubTransportError", .message = entry.message }),
            .bad_request => |entry| try writer.write(.{ .@"error" = "bad_request", .message = entry.message }),
        }
    }
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, fail: Failure };
}

pub fn decode(comptime T: type, allocator: Allocator, raw: []const u8) StoreError!std.json.Parsed(T) {
    const document = json.parseTyped(T, allocator, raw, .{ .max_frame = maximum_row_bytes, .max_depth = 48, .max_tokens = 65_536 }, true) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResourceLimit => return error.ResourceLimit,
        else => return error.Corrupt,
    };
    errdefer document.deinit();
    const item = document.value;
    if (T == Changeset) {
        if (!validId(item.id) or !validId(item.sandboxId) or !validId(item.authorId)) return error.Corrupt;
        const parent = item.requestParentChangesetId;
        if (parent != .null and parent != .string) return error.Corrupt;
        const snapshot = item.storageSnapshot;
        if (snapshot) |snap| if (!equal(snap.sandboxId, item.sandboxId)) return error.Corrupt;
        if (item.landReceipt) |land| {
            if (snapshot) |snap| {
                if (!equal(land.snapshotId, snap.snapshotId) or !equal(land.repoId, snap.repoId) or
                    !equal(land.sandboxId, snap.sandboxId) or !equal(land.baseCommitId, snap.baseCommitId) or
                    !equal(land.headCommitId, snap.headCommitId)) return error.Corrupt;
            }
        }
    } else if (T == Sandbox) {
        if (!validId(item.id) or !validId(item.ownerId) or (item.kind == .repo) != (item.repo != null)) return error.Corrupt;
        if (item.stopOperationId) |operation| if (!validOperation(operation)) return error.Corrupt;
    }
    return document;
}

pub fn validId(id: []const u8) bool {
    if (id.len == 0 or id.len > 512 or !std.unicode.utf8ValidateSlice(id)) return false;
    for (id) |byte| if (byte < 32 or byte == 127) return false;
    return true;
}

pub fn validOperation(id: []const u8) bool {
    if (id.len == 0 or id.len > 128) return false;
    for (id) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-') return false;
    return true;
}

pub fn slug(allocator: Allocator, org: []const u8, repo: []const u8) (Allocator.Error || error{InvalidRepository})![]u8 {
    const owner = std.mem.trim(u8, org, " \t\r\n");
    var name = std.mem.trim(u8, repo, " \t\r\n");
    if (name.len >= 4 and std.ascii.eqlIgnoreCase(name[name.len - 4 ..], ".git")) name = name[0 .. name.len - 4];
    if (owner.len == 0 or owner.len > 39 or !std.ascii.isAlphanumeric(owner[0]) or
        name.len == 0 or name.len > 100 or equal(name, ".") or equal(name, "..")) return error.InvalidRepository;
    for (owner) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return error.InvalidRepository;
    for (name) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "._-", byte) == null) return error.InvalidRepository;
    const key = try allocator.alloc(u8, owner.len + 1 + name.len);
    _ = std.ascii.lowerString(key[0..owner.len], owner);
    key[owner.len] = '/';
    _ = std.ascii.lowerString(key[owner.len + 1 ..], name);
    return key;
}

pub fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
