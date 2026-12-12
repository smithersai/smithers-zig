//! Existing Control schema interoperability over connection-owned transactions.
const std = @import("std");
const database = @import("../database.zig");
const cipher = @import("credential_cipher.zig");
const credential = @import("credential.zig");
const credentials = @import("credential_store.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, writer: *database.DurableWriter) !void {
    const Fixture = struct {
        counter: u8 = 0,
        refuse: ?credential.Operation = null,
        caller_name: ?[]u8 = null,

        fn approve(context: ?*const anyopaque, current_io: std.Io, operation: credential.Operation, reference: ?credential.Reference) (std.Io.Cancelable || error{Unauthorized})!void {
            try current_io.checkCancel();
            const fixture: *const @This() = @ptrCast(@alignCast(context orelse return error.Unauthorized));
            if (fixture.refuse == operation) return error.Unauthorized;
            if (fixture.caller_name) |name| {
                if (reference == null or !std.mem.eql(u8, reference.?.name, "Local fixture")) return error.Unauthorized;
                name[0] = 'X';
            }
        }

        fn clock(_: ?*anyopaque, _: std.Io) i64 {
            return 411;
        }

        fn fill(context: ?*anyopaque, _: std.Io, bytes: []u8) error{Unavailable}!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Unavailable));
            fixture.counter += 1;
            @memset(bytes, fixture.counter);
        }
    };
    var fixture: Fixture = .{};
    var native: cipher.Native = undefined;
    try native.init(cipher.Redacted.init("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="), .{ .context = &fixture, .fill = Fixture.fill }, null);
    defer native.deinit();
    const crypt = native.service();
    const storage: credentials.Sql = .{ .writer = writer };
    const store = storage.service();
    const ref: cipher.Context = .{ .id = "opaque-fixture", .name = "fixture connection", .version = 1 };
    const plaintext = cipher.Redacted.init("synthetic plaintext");
    var first = try crypt.seal(crypt.context, allocator, io, plaintext, ref);
    defer first.deinit(allocator);
    var row: credentials.Record = .{
        .id = ref.id,
        .name = ref.name,
        .version = ref.version,
        .updated_at_ms = 10,
        .encrypted = first.sealed(),
    };
    try std.testing.expect((try store.read(store.context, allocator, io, ref.id)) == null);
    try std.testing.expect((try store.write(store.context, io, row, null)) == .committed);
    try std.testing.expectEqual(@as(u64, 1), (try store.write(store.context, io, row, null)).CredentialConflict.actual_version);
    var archived = (try store.read(store.context, allocator, io, ref.id)).?;
    defer archived.deinit();
    try std.testing.expect(!std.mem.eql(u8, plaintext.reveal(), archived.record.encrypted.ciphertext));
    try std.testing.expectEqualStrings(first.ciphertext, archived.record.encrypted.ciphertext);
    var opened = try crypt.open(crypt.context, allocator, io, archived.record.encrypted, archived.record.metadata());
    defer opened.deinit(allocator);
    try std.testing.expect(std.mem.eql(u8, plaintext.reveal(), opened.redacted().reveal()));

    try store.remove(store.context, io, ref.id);
    try store.remove(store.context, io, ref.id);
    var replacement = try crypt.seal(crypt.context, allocator, io, plaintext, ref);
    defer replacement.deinit(allocator);
    row.encrypted = replacement.sealed();
    row.updated_at_ms = 15;
    try std.testing.expect((try store.write(store.context, io, row, null)) == .committed);
    try std.testing.expect(!try store.remove_if(store.context, io, archived.record));
    var metadata = ref;
    metadata.version += 1;
    var next = try crypt.seal(crypt.context, allocator, io, cipher.Redacted.init("synthetic replacement"), metadata);
    defer next.deinit(allocator);
    row.version = 2;
    row.encrypted = next.sealed();
    row.updated_at_ms = 17;
    const aba = (try store.write(store.context, io, row, archived.record.encrypted)).CredentialConflict;
    try std.testing.expectEqual(aba.expected_version, aba.actual_version);
    try std.testing.expect((try store.write(store.context, io, row, replacement.sealed())) == .committed);

    var page = try store.list(store.context, allocator, io);
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 1), page.records.len);
    const retained = page.records[0];
    try std.testing.expectEqual(@as(u64, 17), retained.updated_at_ms);
    try std.testing.expectEqual(@as(u64, 2), retained.version);
    try std.testing.expectEqualStrings(ref.name, retained.name);
    try std.testing.expectEqualStrings(next.ciphertext, retained.encrypted.ciphertext);
    try store.remove(store.context, io, ref.id);

    const service: credential.Service = .{
        .store = store,
        .cipher = crypt,
        .authority = .{ .context = &fixture, .check = Fixture.approve },
        .clock = .{ .context = null, .now_ms = Fixture.clock },
    };
    const local: credential.Reference = .{ .id = "authorized-fixture", .name = "Local fixture" };
    fixture.refuse = .create;
    const previous_count = fixture.counter;
    try std.testing.expectError(error.Unauthorized, service.create(allocator, io, local, plaintext));
    try std.testing.expectEqual(previous_count, fixture.counter);
    fixture.refuse = null;
    var name = "Local fixture".*;
    fixture.caller_name = &name;
    var created = try service.create(allocator, io, .{ .id = local.id, .name = &name }, plaintext);
    defer created.deinit();
    try std.testing.expectEqualStrings("Xocal fixture", &name);
    try std.testing.expectEqualStrings(local.name, created.reference.value.name);
    try std.testing.expect(created.state == .committed);
    fixture.caller_name = null;
    var refs = try service.list(allocator, io);
    defer refs.deinit();
    try std.testing.expectEqual(@as(usize, 1), refs.references.len);
    try std.testing.expectEqualStrings(local.id, refs.references[0].id);

    var fetched = try service.get(allocator, io, local.id);
    defer fetched.deinit();
    try std.testing.expectEqualStrings(local.name, fetched.value.name);
    try std.testing.expectError(error.Unauthorized, service.get(allocator, io, "absent"));
    try std.testing.expectError(error.Unauthorized, service.resolve(allocator, io, .{ .id = local.id, .name = &name }));
    fixture.refuse = .resolve;
    try std.testing.expectError(error.Unauthorized, service.resolve(allocator, io, local));
    fixture.refuse = null;

    const different = cipher.Redacted.init("synthetic replacement");
    var conflict = try service.rotate(allocator, io, local, different, different);
    defer conflict.deinit();
    try std.testing.expectEqual(@as(u64, 1), conflict.state.CredentialConflict.actual_version);
    var rotated = try service.rotate(allocator, io, local, different, plaintext);
    defer rotated.deinit();
    try std.testing.expect(rotated.state == .committed);
    var value = try service.resolve(allocator, io, local);
    defer value.deinit(allocator);
    try std.testing.expect(std.mem.eql(u8, value.redacted().reveal(), different.reveal()));
    var updated = (try store.read(store.context, allocator, io, local.id)).?;
    defer updated.deinit();
    try std.testing.expectEqual(@as(u64, 411), updated.record.updated_at_ms);
    try service.revoke(allocator, io, local);
    try std.testing.expectError(error.Unauthorized, service.resolve(allocator, io, local));
}
