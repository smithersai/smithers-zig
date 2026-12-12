//! Host-authorized credential references over an injected store and cipher.
const std = @import("std");
const buffers = @import("../secrets/sensitive.zig");
const cipher = @import("credential_cipher.zig");
const records = @import("credential_store.zig");
const protocol = @import("protocol.zig");
const run_store = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_text = 16 * 1024;
const max_plaintext = cipher.max_secret;

pub const Error = records.Error || error{ Unauthorized, InvalidInput };
pub const Reference = struct { id: []const u8, name: []const u8 };
pub const Operation = enum { list, get, create, resolve, rotate, revoke };

pub const Authority = struct {
    context: ?*const anyopaque,
    check: *const fn (?*const anyopaque, Io, Operation, ?Reference) (Io.Cancelable || error{Unauthorized})!void,

    /// Explicit policy for a host which trusts its only local caller.
    pub const trusted_local: Authority = .{ .context = null, .check = allow };

    fn allow(_: ?*const anyopaque, io: Io, _: Operation, _: ?Reference) Io.Cancelable!void {
        try io.checkCancel();
    }
};

pub const Page = struct {
    arena: std.heap.ArenaAllocator,
    references: []const Reference,

    pub fn deinit(page: *Page) void {
        page.arena.deinit();
        page.* = undefined;
    }
};

pub const OwnedReference = struct {
    arena: std.heap.ArenaAllocator,
    value: Reference,

    pub fn deinit(reference: *OwnedReference) void {
        reference.arena.deinit();
        reference.* = undefined;
    }
};

pub const Mutation = struct {
    reference: OwnedReference,
    state: records.Write,

    pub fn deinit(mutation: *Mutation) void {
        mutation.reference.deinit();
        mutation.* = undefined;
    }
};

pub const Service = struct {
    store: records.Store,
    cipher: cipher.Cipher,
    authority: Authority,
    clock: run_store.Clock,

    pub fn list(service: Service, allocator: Allocator, io: Io) Error!Page {
        try service.authorize(io, .list, null);
        var stored = try service.store.list(service.store.context, allocator, io);
        defer stored.deinit();
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const references = try arena.allocator().alloc(Reference, stored.records.len);
        for (stored.records, references) |row, *reference| reference.* = try copy(arena.allocator(), referenceOf(row));
        return .{ .arena = arena, .references = references };
    }

    pub fn get(service: Service, allocator: Allocator, io: Io, id: []const u8) Error!OwnedReference {
        if (!validText(id)) return error.Unauthorized;
        var stored = (try service.store.read(service.store.context, allocator, io, id)) orelse return error.Unauthorized;
        defer stored.deinit();
        var reference = try own(allocator, referenceOf(stored.record));
        errdefer reference.deinit();
        try service.authorize(io, .get, reference.value);
        return reference;
    }

    pub fn create(service: Service, allocator: Allocator, io: Io, reference: Reference, secret: cipher.Redacted) Error!Mutation {
        if (!validReference(reference)) return error.InvalidInput;
        var owned = try own(allocator, reference);
        errdefer owned.deinit();
        var sensitive = buffers.Buffers.init(allocator);
        defer sensitive.deinit();
        const captured = try capture(&sensitive, secret);
        try service.authorize(io, .create, owned.value);
        const outcome = try service.put(allocator, io, owned.value, captured, 1, null);
        return .{ .reference = owned, .state = outcome };
    }

    pub fn resolve(service: Service, allocator: Allocator, io: Io, reference: Reference) Error!cipher.Secret {
        var stored = try service.authenticate(allocator, io, .resolve, reference);
        defer stored.deinit();
        return service.cipher.open(service.cipher.context, allocator, io, stored.record.encrypted, stored.record.metadata());
    }

    pub fn rotate(service: Service, allocator: Allocator, io: Io, reference: Reference, replacement: cipher.Redacted, expected: ?cipher.Redacted) Error!Mutation {
        if (!validReference(reference)) return error.Unauthorized;
        var owned = try own(allocator, reference);
        errdefer owned.deinit();
        var sensitive = buffers.Buffers.init(allocator);
        defer sensitive.deinit();
        const captured = try capture(&sensitive, replacement);
        const prior = if (expected) |value| try capture(&sensitive, value) else null;
        var stored = try service.authenticate(allocator, io, .rotate, owned.value);
        defer stored.deinit();
        const row = stored.record;
        if (prior) |value| {
            var opened = try service.cipher.open(service.cipher.context, allocator, io, row.encrypted, row.metadata());
            defer opened.deinit(allocator);
            if (!sameSecret(opened.redacted(), value)) return .{
                .reference = owned,
                .state = .{ .CredentialConflict = .{ .id = owned.value.id, .expected_version = row.version, .actual_version = row.version } },
            };
        }
        if (row.version >= protocol.max_safe_integer) return error.PersistenceError;
        const outcome = try service.put(allocator, io, owned.value, captured, row.version + 1, row.encrypted);
        return .{ .reference = owned, .state = outcome };
    }

    pub fn revoke(service: Service, allocator: Allocator, io: Io, reference: Reference) Error!void {
        var stored = try service.authenticate(allocator, io, .revoke, reference);
        defer stored.deinit();
        if (!try service.store.remove_if(service.store.context, io, stored.record)) return error.Unauthorized;
    }

    fn authorize(service: Service, io: Io, operation: Operation, reference: ?Reference) Error!void {
        try io.checkCancel();
        try service.authority.check(service.authority.context, io, operation, reference);
        try io.checkCancel();
    }

    fn authenticate(service: Service, allocator: Allocator, io: Io, operation: Operation, reference: Reference) Error!records.OwnedRecord {
        if (!validReference(reference)) return error.Unauthorized;
        var snapshot = try own(allocator, reference);
        defer snapshot.deinit();
        try service.authorize(io, operation, snapshot.value);
        var current = (try service.store.read(service.store.context, allocator, io, snapshot.value.id)) orelse return error.Unauthorized;
        errdefer current.deinit();
        if (!std.mem.eql(u8, current.record.id, snapshot.value.id) or
            !std.mem.eql(u8, current.record.name, snapshot.value.name)) return error.Unauthorized;
        return current;
    }

    fn put(service: Service, allocator: Allocator, io: Io, reference: Reference, secret: cipher.Redacted, version: u64, previous: ?cipher.Sealed) Error!records.Write {
        if (!std.unicode.utf8ValidateSlice(secret.reveal())) return error.InvalidInput;
        const metadata: cipher.Context = .{ .id = reference.id, .name = reference.name, .version = version };
        var sealed = try service.cipher.seal(service.cipher.context, allocator, io, secret, metadata);
        defer sealed.deinit(allocator);
        try io.checkCancel();
        const now = service.clock.now_ms(service.clock.context, io);
        if (now < 0 or now > protocol.max_safe_integer) return error.PersistenceError;
        const outcome = try service.store.write(service.store.context, io, .{
            .id = reference.id,
            .name = reference.name,
            .encrypted = sealed.sealed(),
            .version = version,
            .updated_at_ms = @intCast(now),
        }, previous);
        return switch (outcome) {
            .committed => .committed,
            .CredentialConflict => |conflict| .{ .CredentialConflict = .{
                .id = reference.id,
                .expected_version = conflict.expected_version,
                .actual_version = conflict.actual_version,
            } },
        };
    }
};

fn referenceOf(row: records.Record) Reference {
    return .{ .id = row.id, .name = row.name };
}

fn copy(allocator: Allocator, reference: Reference) Allocator.Error!Reference {
    const id = try allocator.dupe(u8, reference.id);
    errdefer allocator.free(id);
    return .{ .id = id, .name = try allocator.dupe(u8, reference.name) };
}

fn own(allocator: Allocator, reference: Reference) Allocator.Error!OwnedReference {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const value = try copy(arena.allocator(), reference);
    return .{ .arena = arena, .value = value };
}

fn validReference(reference: Reference) bool {
    return validText(reference.id) and validText(reference.name);
}

fn validText(text: []const u8) bool {
    return text.len <= max_text and std.mem.indexOfScalar(u8, text, 0) == null and std.unicode.utf8ValidateSlice(text);
}

fn capture(sensitive: *buffers.Buffers, value: cipher.Redacted) Error!cipher.Redacted {
    const bytes = value.reveal();
    if (bytes.len > max_plaintext) return error.InvalidInput;
    return cipher.Redacted.init(try sensitive.dupe(bytes));
}

fn sameSecret(left: cipher.Redacted, right: cipher.Redacted) bool {
    const first = left.reveal();
    const second = right.reveal();
    if (first.len != second.len) return false;
    return std.crypto.timing_safe.compare(u8, first, second, .big) == .eq;
}
