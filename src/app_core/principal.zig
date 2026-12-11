//! Door evidence and issuer-local authority for the headless app core.
const std = @import("std");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;

pub const Act = enum { agent, app, flow };
pub const PersonDoor = enum { strip, key, slash, palette };
pub const Door = enum { mcp, incur, sdk, @"gui.strip", @"gui.key", @"gui.slash", @"gui.palette", @"gui.frame" };
pub const DoorClass = enum { mcp, incur, sdk, gui };

pub const RedactedCredential = struct {
    value: Text,

    pub fn format(_: RedactedCredential, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[REDACTED]");
    }

    pub fn jsonStringify(_: RedactedCredential, stream: anytype) !void {
        try stream.write("[REDACTED]");
    }
};

pub const PersonEvidence = struct { door: PersonDoor, session: Text };

pub const Evidence = union(enum) {
    mcp: struct { transport: enum { stdio, http }, token_ref: Text },
    incur: struct { session_file: Text },
    sdk: RedactedCredential,
    person: PersonEvidence,
    frame: struct { session: Text, plugin: Text },

    pub fn class(evidence: Evidence) DoorClass {
        return switch (evidence) {
            .mcp => .mcp,
            .incur => .incur,
            .sdk => .sdk,
            .person, .frame => .gui,
        };
    }

    pub fn credential(evidence: Evidence) Text {
        return switch (evidence) {
            .mcp => |entry| entry.token_ref,
            .incur => |entry| entry.session_file,
            .sdk => |entry| entry.value,
            .person => |entry| entry.session,
            .frame => |entry| entry.session,
        };
    }

    pub fn door(evidence: Evidence) Door {
        return switch (evidence) {
            .mcp => .mcp,
            .incur => .incur,
            .sdk => .sdk,
            .frame => .@"gui.frame",
            .person => |entry| switch (entry.door) {
                .strip => .@"gui.strip",
                .key => .@"gui.key",
                .slash => .@"gui.slash",
                .palette => .@"gui.palette",
            },
        };
    }
};

/// Transport JSON carries references. An SDK credential must be provided as a
/// typed, redacted value by the host.
pub fn evidenceOf(raw: std.json.Value) AuthRefused!Evidence {
    if (raw != .object) return error.UnknownDoor;
    const kind = string(raw, "kind") orelse return error.UnknownDoor;
    if (equal(kind, "mcp")) {
        const ref = string(raw, "tokenRef") orelse return error.UnknownDoor;
        const transport = string(raw, "transport") orelse return error.UnknownDoor;
        return .{ .mcp = .{
            .transport = if (equal(transport, "stdio")) .stdio else if (equal(transport, "http"))
                .http
            else
                return error.UnknownDoor,
            .token_ref = ref,
        } };
    }
    if (equal(kind, "incur")) return .{ .incur = .{
        .session_file = string(raw, "sessionFile") orelse return error.UnknownDoor,
    } };
    if (!equal(kind, "gui")) return error.UnknownDoor;
    const door = string(raw, "door") orelse return error.UnknownDoor;
    const session = string(raw, "session") orelse return error.UnknownDoor;
    if (equal(door, "frame")) return .{ .frame = .{
        .session = session,
        .plugin = string(raw, "plugin") orelse return error.UnknownDoor,
    } };
    return .{ .person = .{ .session = session, .door = std.meta.stringToEnum(PersonDoor, door) orelse
        return error.UnknownDoor } };
}

fn string(value: std.json.Value, key: Text) ?Text {
    const found = value.object.get(key) orelse return null;
    return if (found == .string and valid(found.string)) found.string else null;
}

pub const Binding = union(enum) { person, frame: Text };

pub const Session = struct {
    subject: Text,
    session: Text,
    capabilities: []const Text,
    ceiling: ?[]const Text = null,
    gui: ?Binding = null,
};

pub const Authority = struct {
    subject: Text,
    session: Text,
    door: Door,
    act: ?Act,
    capabilities: []const Text,
    plugin: ?Text = null,
};

pub const AuthRefused = error{ UnknownCredential, UnknownDoor, DoorMismatch, NotAPerson, ReceiptInvalid, ReceiptExpired };
pub const Error = AuthRefused || Allocator.Error || std.Io.Cancelable || error{ EntropyUnavailable, ResourceLimit };
pub const tag = "@smthrs/app-core/AuthRefused";

pub fn reason(refusal: Error) ?Text {
    return switch (refusal) {
        error.UnknownCredential => "unknown_credential",
        error.UnknownDoor => "unknown_door",
        error.DoorMismatch => "door_mismatch",
        error.NotAPerson => "not_a_person",
        error.ReceiptInvalid => "receipt_invalid",
        error.ReceiptExpired => "receipt_expired",
        error.OutOfMemory, error.Canceled, error.EntropyUnavailable, error.ResourceLimit => null,
    };
}

pub const Verify = struct {
    context: ?*anyopaque,
    /// Returned session fields borrow the request allocator or stable host storage.
    session: *const fn (?*anyopaque, Allocator, std.Io, Evidence) Error!Session,
};

pub const Sessions = struct {
    digest: crypto.Digest,
    grants: []const Grant,
    plugins: []const Plugin = &.{},

    pub const Grant = struct { credential_hash: [32]u8, door: DoorClass, session: Session };
    pub const Plugin = struct { installation: Text, ceiling: []const Text };

    pub fn service(store: *Sessions) Verify {
        return .{ .context = store, .session = lookup };
    }

    fn lookup(ctx: ?*anyopaque, allocator: Allocator, io: std.Io, evidence: Evidence) Error!Session {
        const store: *const Sessions = @ptrCast(@alignCast(ctx orelse return error.UnknownCredential));
        try io.checkCancel();
        const key = store.digest.hash(evidence.credential()) catch return error.UnknownCredential;
        for (store.grants) |grant| {
            if (grant.door != evidence.class() or
                !std.crypto.timing_safe.eql([32]u8, key, grant.credential_hash)) continue;
            var session = grant.session;
            const binding = session.gui orelse return session;
            if (binding == .frame) {
                const ceiling = store.ceilingFor(binding.frame);
                session.ceiling = if (session.ceiling) |held| try within(allocator, held, ceiling) else ceiling;
            }
            return session;
        }
        return error.UnknownCredential;
    }

    fn ceilingFor(store: *const Sessions, installation: Text) []const Text {
        for (store.plugins) |plugin| if (equal(plugin.installation, installation)) return plugin.ceiling;
        return &.{};
    }
};

pub fn bind(allocator: Allocator, evidence: Evidence, session: Session) Error!Authority {
    if (!valid(session.subject) or session.subject.len == 0 or !valid(session.session) or session.session.len == 0)
        return error.UnknownCredential;
    for (session.capabilities) |entry| if (!valid(entry)) return error.UnknownCredential;
    if (session.ceiling) |ceiling| {
        for (ceiling) |entry| if (!valid(entry)) return error.UnknownCredential;
    }
    const act: ?Act = switch (evidence) {
        .mcp, .incur, .sdk => blk: {
            if (session.gui != null) return error.DoorMismatch;
            break :blk if (evidence == .sdk) .flow else .agent;
        },
        .person => blk: {
            const binding = session.gui orelse return error.DoorMismatch;
            if (binding != .person) return error.DoorMismatch;
            break :blk null;
        },
        .frame => |entry| blk: {
            const binding = session.gui orelse return error.DoorMismatch;
            if (binding != .frame or !equal(binding.frame, entry.plugin)) return error.DoorMismatch;
            break :blk .app;
        },
    };
    return clone(allocator, .{
        .subject = session.subject,
        .session = session.session,
        .door = evidence.door(),
        .act = act,
        .capabilities = if (session.ceiling) |ceiling| try within(allocator, session.capabilities, ceiling) else session.capabilities,
        .plugin = if (evidence == .frame) evidence.frame.plugin else null,
    });
}

/// Allocator is the caller's result arena. Authority outlives the session provider.
pub fn clone(allocator: Allocator, source: Authority) Allocator.Error!Authority {
    return .{
        .subject = try allocator.dupe(u8, source.subject),
        .session = try allocator.dupe(u8, source.session),
        .door = source.door,
        .act = source.act,
        .capabilities = try copyCapabilities(allocator, source.capabilities),
        .plugin = if (source.plugin) |plugin| try allocator.dupe(u8, plugin) else null,
    };
}

pub fn valid(value: Text) bool {
    return value.len <= 4096 and std.unicode.utf8ValidateSlice(value) and std.mem.findScalar(u8, value, 0) == null;
}

pub fn contains(items: []const Text, exact: Text) bool {
    for (items) |item| if (equal(item, exact)) return true;
    return false;
}

pub fn copyCapabilities(allocator: Allocator, values: []const Text) Allocator.Error![]const Text {
    const copied = try allocator.alloc(Text, values.len);
    for (copied, values) |*entry, value| entry.* = try allocator.dupe(u8, value);
    return copied;
}

fn within(allocator: Allocator, held: []const Text, ceiling: []const Text) Allocator.Error![]const Text {
    var narrowed: std.ArrayList(Text) = .empty;
    defer narrowed.deinit(allocator);
    for (held) |value| if (contains(ceiling, value)) try narrowed.append(allocator, value);
    return narrowed.toOwnedSlice(allocator);
}

pub fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}

pub fn own(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn release(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}
