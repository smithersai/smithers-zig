//! Private settings and origin-scoped session readback.
const std = @import("std");
const json = @import("../rpc/json.zig");
const config = @import("config.zig");

const Allocator = std.mem.Allocator;
pub const Redacted = @import("../secrets/binding.zig").Redacted;
pub const Error = Allocator.Error || std.Io.Cancelable || error{ SessionFailed, LiveBackendNotDeployed };
pub const StoreError = Allocator.Error || std.Io.Cancelable || error{ Unavailable, TooLarge };
pub const Status = enum { started, pending, @"signed-in", @"signed-out", declined, expired, failed };

pub const Settings = struct {
    xdg_config_home: []const u8 = "",
    home: []const u8 = "",

    /// The caller owns the directory path. The host controls which filesystem
    /// this path resolves against.
    pub fn directory(settings: Settings, allocator: Allocator) (Allocator.Error || error{SessionFailed})![]u8 {
        if (settings.xdg_config_home.len != 0)
            return std.fs.path.join(allocator, &.{ settings.xdg_config_home, "vibelang-factory" });
        if (settings.home.len != 0)
            return std.fs.path.join(allocator, &.{ settings.home, ".config", "vibelang-factory" });
        return error.SessionFailed;
    }
};

pub const File = enum {
    session,
    mock_session,
    pending_device,

    pub fn name(file: File) []const u8 {
        return switch (file) {
            .session => "session.json",
            .mock_session => "mock-session.json",
            .pending_device => "device.json",
        };
    }
};

pub const Storage = struct {
    context: ?*anyopaque = null,
    /// Return allocator-owned bytes for one private settings record. Hosts
    /// enforce access to the authorized directory and the byte limit.
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, File, usize) StoreError!?[]const u8,
};

pub const Clock = struct {
    context: ?*anyopaque = null,
    now_ms: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!i64,
};

const Session = struct { origin: []const u8, cookie: []const u8, login: []const u8 };
const Explicit = struct { origin: []const u8, cookie: []const u8 };
const Pending = struct {
    origin: []const u8,
    clientId: []const u8,
    nextPollAt: f64,
    deviceCode: []const u8,
    userCode: []const u8,
    verificationUri: []const u8,
    intervalSeconds: f64,
    expiresAt: f64,
};

/// Only the authorized caller's request transport should consume this lease.
/// Durable readback returns public Status separately.
pub const Lease = struct {
    arena: *std.heap.ArenaAllocator,
    cookie: Redacted,
    origin: []const u8,

    pub fn deinit(lease: Lease) void {
        const alloc = lease.arena.child_allocator;
        lease.arena.deinit();
        alloc.destroy(lease.arena);
    }

    pub fn format(_: Lease, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("<vibelang session>");
    }

    pub fn jsonStringify(lease: Lease, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{ .origin = lease.origin, .cookie = lease.cookie });
    }
};

pub const Reader = struct {
    storage: Storage,
    settings: Settings,
    clock: Clock,

    /// Read only for an exact-origin live request. An explicitly configured
    /// nonempty session is checked exclusively and never falls back to disk.
    pub fn cookieForRequest(reader: Reader, allocator: Allocator, io: std.Io, backend: config.Backend, request_url: []const u8, explicit: ?Redacted) Error!?Lease {
        if (backend != .live) return null;
        const origin = config.Origin.parse(backend.live.text) orelse return error.LiveBackendNotDeployed;
        if (!origin.matchesRequest(request_url)) return null;

        if (explicit) |override| if (override.reveal().len != 0) {
            const parsed = json.parseTyped(Explicit, allocator, override.reveal(), limits, true) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.LiveBackendNotDeployed,
            };
            errdefer parsed.deinit();
            if (!validFor(origin, parsed.value.origin, parsed.value.cookie)) return error.LiveBackendNotDeployed;
            return .{ .arena = parsed.arena, .origin = parsed.value.origin, .cookie = Redacted.init(parsed.value.cookie) };
        };

        const parsed = (try reader.read(Session, allocator, io, .session)) orelse return null;
        if (!validFor(origin, parsed.value.origin, parsed.value.cookie)) {
            parsed.deinit();
            return null;
        }
        return .{ .arena = parsed.arena, .origin = parsed.value.origin, .cookie = Redacted.init(parsed.value.cookie) };
    }

    /// The caller owns the login bytes. The mock selection reads its dedicated
    /// record and never needs the live cookie or pending device grant.
    pub fn mockLogin(reader: Reader, allocator: Allocator, io: std.Io) Error!?[]u8 {
        const parsed = (try reader.read(Session, allocator, io, .mock_session)) orelse return null;
        defer parsed.deinit();
        if (!std.mem.eql(u8, parsed.value.origin, "mock")) return null;
        return try allocator.dupe(u8, parsed.value.login);
    }

    /// Inspect the pending record without polling. Only a status is returned.
    pub fn pendingStatus(reader: Reader, allocator: Allocator, io: std.Io, origin: config.Origin) Error!?Status {
        const parsed = (try reader.read(Pending, allocator, io, .pending_device)) orelse return null;
        defer parsed.deinit();
        if (!std.mem.eql(u8, parsed.value.origin, origin.text)) return null;
        const now: f64 = @floatFromInt(try reader.clock.now_ms(reader.clock.context, io));
        return if (parsed.value.expiresAt <= now) .expired else .pending;
    }

    fn read(reader: Reader, comptime T: type, allocator: Allocator, io: std.Io, file: File) Error!?std.json.Parsed(T) {
        const directory = reader.settings.directory(allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SessionFailed => return null,
        };
        defer allocator.free(directory);
        const raw = (reader.storage.read(reader.storage.context, allocator, io, directory, file, limits.max_frame) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.Unavailable, error.TooLarge => return null,
        }) orelse return null;
        defer allocator.free(raw);
        const parsed = json.parseTyped(T, allocator, raw, limits, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPayload, error.InvalidJson, error.ResourceLimit => return null,
        };
        return parsed;
    }
};

const limits: json.Limits = .{ .max_frame = 32 * 1024, .max_depth = 32, .max_tokens = 1024 };

fn validFor(origin: config.Origin, stored_origin: []const u8, cookie: []const u8) bool {
    return std.mem.eql(u8, stored_origin, origin.text) and origin.acceptsCookie(cookie);
}

pub fn decodeStatus(value: []const u8) error{SignInFailed}!Status {
    return std.meta.stringToEnum(Status, value) orelse return error.SignInFailed;
}
