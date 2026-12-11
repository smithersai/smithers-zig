//! Conformance for principal minting, protected launch, and projection privacy.
const std = @import("std");
const app = @import("../app_core.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const principal = app.principal;
const auth = app.credentials;
const core = app.core;
const Json = std.json.Value;

const Fixture = struct {
    now: u64 = 20,
    random_call: u8 = 0,
    projection_calls: usize = 0,
    verifier_calls: usize = 0,

    fn clock(ptr: ?*anyopaque, _: std.Io) std.Io.Cancelable!u64 {
        const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.Canceled));
        return fixture.now;
    }

    fn random(ptr: ?*anyopaque, _: std.Io, bytes: []u8) (std.Io.Cancelable || error{EntropyUnavailable})!void {
        const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.EntropyUnavailable));
        fixture.random_call +%= 1;
        @memset(bytes, fixture.random_call);
    }

    fn sources(fixture: *@This()) auth.Sources {
        return .{ .context = fixture, .now_ms = clock, .random = random };
    }

    fn issuer(fixture: *@This(), store: *principal.Sessions) principal.Error!auth.Issuer {
        return auth.Issuer.init(std.testing.allocator, std.testing.io, store.service(), fixture.sources(), .standard, .{});
    }

    fn validation(
        ptr: ?*anyopaque,
        _: Allocator,
        _: std.Io,
        schema: Json,
        payload: Json,
    ) core.CoreError!bool {
        const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.OperationFailed));
        fixture.verifier_calls += 1;
        const required = schema.object.get("required") orelse return true;
        for (required.array.items) |name| {
            if (!payload.object.contains(name.string)) return false;
        }
        return true;
    }

    fn projections(
        ptr: ?*anyopaque,
        _: Allocator,
        _: std.Io,
        collection: []const u8,
        key: ?[]const u8,
    ) core.CoreError!core.Rows {
        const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.OperationFailed));
        fixture.projection_calls += 1;
        if (!std.mem.eql(u8, collection, "docs")) return error.NotFound;
        if (key) |name| {
            if (!std.mem.eql(u8, name, "current")) return .{ .seq = 17, .values = &.{} };
        }
        return .{ .seq = 17, .values = &.{.{ .string = "current row" }} };
    }

    fn provenance(ptr: ?*anyopaque, _: Allocator, _: std.Io, ref: []const u8) core.CoreError!core.CauseLookup {
        const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.OperationFailed));
        fixture.projection_calls += 1;
        if (!std.mem.eql(u8, ref, "private")) return .{ .seq = 17, .value = null };
        return .{ .seq = 17, .value = .{
            .owner = "alice",
            .receipt = .{
                .output_ref = "private",
                .run_id = "synthetic-run",
                .node_id = "docs/create",
                .attempt = 1,
                .journal_seq = 17,
                .plan_ref = .{ .plan = .{ .page = "page-1", .block_id = "block-2", .rev = "rev-3" } },
                .prompt_hash = @splat('a'),
            },
        } };
    }

    fn service(fixture: *@This(), issued: *auth.Issuer, records: []const core.Registration) core.CoreError!core.Service {
        return core.Service.init(
            std.testing.allocator,
            std.testing.io,
            issued,
            .standard,
            .{ .context = fixture, .check = validation },
            .{ .context = fixture, .rows = projections, .provenance = provenance },
            &.{"cause"},
            records,
        );
    }
};

fn parse(text: []const u8) !std.json.Parsed(Json) {
    return std.json.parseFromSlice(Json, std.testing.allocator, text, .{});
}

test "credential grants constrain door class, frame installation, token and plugin capabilities" {
    var fixture: Fixture = .{};
    const digest = crypto.Digest.standard;
    const grant_list: []const principal.Sessions.Grant = &.{
        .{ .credential_hash = try digest.hash("frame"), .door = .gui, .session = .{
            .subject = "person",
            .session = "one",
            .capabilities = &.{ "public", "token-only", "plugin-only" },
            .ceiling = &.{ "public", "token-only" },
            .gui = .{ .frame = "app@one" },
        } },
        .{ .credential_hash = try digest.hash("person"), .door = .gui, .session = .{
            .subject = "person",
            .session = "one",
            .capabilities = &.{"write"},
            .gui = .person,
        } },
        .{ .credential_hash = try digest.hash("agent"), .door = .mcp, .session = .{
            .subject = "person",
            .session = "one",
            .capabilities = &.{"read"},
        } },
        .{ .credential_hash = try digest.hash("flow"), .door = .sdk, .session = .{
            .subject = "person",
            .session = "one",
            .capabilities = &.{"read"},
        } },
    };
    var store: principal.Sessions = .{ .digest = digest, .grants = grant_list, .plugins = &.{.{
        .installation = "app@one",
        .ceiling = &.{ "public", "plugin-only" },
    }} };
    var issuer = try fixture.issuer(&store);
    defer issuer.deinit();
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();

    const json = try parse("{\"kind\":\"gui\",\"door\":\"frame\",\"session\":\"frame\"," ++
        "\"plugin\":\"app@one\",\"subject\":\"forged\",\"capabilities\":[\"write\"]}");
    defer json.deinit();
    const clean = try principal.evidenceOf(json.value);
    const app_principal = try issuer.mint(clean);
    const facts = (try issuer.authority(scratch.allocator(), app_principal)).?;
    try std.testing.expectEqual(principal.Act.app, facts.act.?);
    try std.testing.expectEqualStrings("person", facts.subject);
    try std.testing.expectEqualStrings("app@one", facts.plugin.?);
    try std.testing.expectEqual(@as(usize, 1), facts.capabilities.len);
    try std.testing.expectEqualStrings("public", facts.capabilities[0]);

    try std.testing.expectError(error.DoorMismatch, issuer.mint(.{ .person = .{ .door = .strip, .session = "frame" } }));
    try std.testing.expectError(error.DoorMismatch, issuer.mint(.{ .frame = .{ .session = "person", .plugin = "app@one" } }));
    try std.testing.expectError(error.DoorMismatch, issuer.mint(.{ .frame = .{ .session = "frame", .plugin = "app@two" } }));
    try std.testing.expectError(error.UnknownCredential, issuer.mint(.{ .incur = .{ .session_file = "agent" } }));
    const mcp = try issuer.mint(.{ .mcp = .{ .transport = .stdio, .token_ref = "agent" } });
    const sdk = try issuer.mint(.{ .sdk = .{ .value = "flow" } });
    try std.testing.expectEqual(principal.Act.agent, (try issuer.authority(scratch.allocator(), mcp)).?.act.?);
    try std.testing.expectEqual(principal.Act.flow, (try issuer.authority(scratch.allocator(), sdk)).?.act.?);
    for (std.enums.values(principal.PersonDoor)) |door| {
        const person = try issuer.mint(.{ .person = .{ .door = door, .session = "person" } });
        try std.testing.expect((try issuer.authority(scratch.allocator(), person)).?.act == null);
        issuer.revoke(person);
    }
    issuer.revoke(app_principal);
    try std.testing.expect((try issuer.authority(scratch.allocator(), app_principal)) == null);
}

test "only the issuer that minted a principal can spend a receipt and every local attempt consumes it" {
    var fixture: Fixture = .{};
    var sibling_fixture: Fixture = .{};
    const digest = crypto.Digest.standard;
    var store: principal.Sessions = .{ .digest = digest, .grants = &.{
        .{ .credential_hash = try digest.hash("person"), .door = .gui, .session = .{
            .subject = "alice",
            .session = "same",
            .capabilities = &.{},
            .gui = .person,
        } },
        .{ .credential_hash = try digest.hash("person-2"), .door = .gui, .session = .{
            .subject = "other",
            .session = "same",
            .capabilities = &.{},
            .gui = .person,
        } },
        .{ .credential_hash = try digest.hash("delegate"), .door = .incur, .session = .{
            .subject = "alice",
            .session = "other",
            .capabilities = &.{},
        } },
    } };
    var issuer = try fixture.issuer(&store);
    defer issuer.deinit();
    var sibling = try sibling_fixture.issuer(&store);
    defer sibling.deinit();
    const evidence: principal.Evidence = .{ .person = .{ .door = .key, .session = "person" } };
    const person = try issuer.mint(evidence);
    const foreign = try sibling.mint(evidence);
    const local_delegate = try issuer.mint(.{ .incur = .{ .session_file = "delegate" } });
    const other_subject = try issuer.mint(.{ .person = .{ .door = .palette, .session = "person-2" } });
    const intent: auth.Confirmed = .{ .operation = "docs/merge", .target = @splat(6) };
    try std.testing.expectError(error.NotAPerson, issuer.receipt(local_delegate, intent));
    try std.testing.expectError(error.NotAPerson, issuer.receipt(foreign, intent));

    var success = try issuer.receipt(person, intent);
    defer success.wipe();
    try std.testing.expectError(error.NotAPerson, issuer.redeem(&success.value, foreign, intent));
    try issuer.redeem(&success.value, person, intent);
    try std.testing.expectError(error.ReceiptInvalid, issuer.redeem(&success.value, person, intent));

    var burned = try issuer.receipt(person, intent);
    defer burned.wipe();
    try std.testing.expectError(error.NotAPerson, issuer.redeem(&burned.value, local_delegate, intent));
    try std.testing.expectError(error.ReceiptInvalid, issuer.redeem(&burned.value, person, intent));

    var wrong_subject = try issuer.receipt(person, intent);
    defer wrong_subject.wipe();
    try std.testing.expectError(error.ReceiptInvalid, issuer.redeem(&wrong_subject.value, other_subject, intent));
    try std.testing.expectError(error.ReceiptInvalid, issuer.redeem(&wrong_subject.value, person, intent));

    var expired = try issuer.receipt(person, intent);
    defer expired.wipe();
    fixture.now += auth.receipt_lifetime_ms;
    try std.testing.expectError(error.ReceiptExpired, issuer.redeem(&expired.value, person, intent));
}

test "launch checks person and capabilities before validation and binds a protected receipt to canonical input" {
    var fixture: Fixture = .{};
    const digest = crypto.Digest.standard;
    var store: principal.Sessions = .{ .digest = digest, .grants = &.{
        .{ .credential_hash = try digest.hash("person"), .door = .gui, .session = .{
            .subject = "alice",
            .session = "one",
            .capabilities = &.{"write"},
            .gui = .person,
        } },
        .{ .credential_hash = try digest.hash("agent"), .door = .incur, .session = .{
            .subject = "alice",
            .session = "agent",
            .capabilities = &.{"write"},
            .ceiling = &.{},
        } },
    } };
    var issuer = try fixture.issuer(&store);
    defer issuer.deinit();
    const schema = try parse("{\"type\":\"object\",\"required\":[\"ref\"]}");
    defer schema.deinit();
    var service = try fixture.service(&issuer, &.{
        .{ .flow = .{ .meta = .{ .tag = "docs/merge", .title = "Merge", .capabilities = &.{"write"} }, .payload_schema = schema.value, .protected = true, .private = true } },
        .{ .flow = .{ .meta = .{ .tag = "docs/update", .title = "Update", .capabilities = &.{"write"} }, .payload_schema = schema.value } },
    });
    defer service.deinit();

    const evidence: principal.Evidence = .{ .person = .{ .door = .strip, .session = "person" } };
    const person = try service.open(evidence);
    defer person.close();
    const agent = try service.open(.{ .incur = .{ .session_file = "agent" } });
    defer agent.close();
    const gpa = std.testing.allocator;
    var refusal: ?[]const u8 = null;
    var published = try person.catalog(gpa, null);
    defer published.deinit();
    published.entries[1].payload.object.getPtr("required").?.* = .null;
    try std.testing.expectError(error.PersonOnly, agent.admit(gpa, .{ .operation = "docs/merge", .payload = .null }, &refusal));
    try std.testing.expectError(error.CapabilityExceeded, agent.admit(gpa, .{ .operation = "docs/update", .payload = .null }, &refusal));
    try std.testing.expectEqual(@as(usize, 0), fixture.verifier_calls);

    const first = try parse("{\"ref\":\"review-1\",\"check\":true}");
    defer first.deinit();
    const second = try parse("{\"check\":true,\"ref\":\"review-1\"}");
    defer second.deinit();
    const other = try parse("{\"ref\":\"review-2\",\"check\":true}");
    defer other.deinit();
    try std.testing.expectError(error.InvalidPayload, person.admit(gpa, .{ .operation = "docs/merge" }, &refusal));
    try std.testing.expectError(error.ReceiptRequired, person.admit(gpa, .{ .operation = "docs/merge", .payload = first.value }, &refusal));

    var token = try service.confirm(gpa, evidence, .{ .operation = "docs/merge", .payload = first.value });
    defer token.wipe();
    try std.testing.expectError(error.ReceiptRequired, person.admit(gpa, .{
        .operation = "docs/merge",
        .payload = other.value,
        .receipt = &token.value,
    }, &refusal));
    try std.testing.expectEqualStrings("receipt_invalid", refusal.?);

    var exact = try service.confirm(gpa, evidence, .{ .operation = "docs/merge", .payload = first.value });
    defer exact.wipe();
    var accepted = try person.admit(gpa, .{ .operation = "docs/merge", .payload = second.value, .receipt = &exact.value }, &refusal);
    defer accepted.deinit();
    try std.testing.expect(accepted.private and accepted.protected);
    try std.testing.expectEqualStrings("alice", accepted.authority.subject);
    try std.testing.expectEqualStrings("docs/merge", accepted.operation);
    try std.testing.expectEqual(try app.cause.promptHash(gpa, digest, "docs/merge", second.value), accepted.prompt_hash);
}

test "catalog and projection use their own copies and deny a foreign issuer or another subject's provenance" {
    var fixture: Fixture = .{};
    var foreign_fixture: Fixture = .{};
    const digest = crypto.Digest.standard;
    var store: principal.Sessions = .{ .digest = digest, .grants = &.{
        .{ .credential_hash = try digest.hash("alice"), .door = .mcp, .session = .{
            .subject = "alice",
            .session = "one",
            .capabilities = &.{ "cause", "read" },
        } },
        .{ .credential_hash = try digest.hash("bob"), .door = .mcp, .session = .{
            .subject = "bob",
            .session = "two",
            .capabilities = &.{"cause"},
        } },
    } };
    var issuer = try fixture.issuer(&store);
    defer issuer.deinit();
    var foreign = try foreign_fixture.issuer(&store);
    defer foreign.deinit();
    const gpa = std.testing.allocator;
    var label = "Read documents".*;
    var service = try fixture.service(&issuer, &.{.{ .projection = .{
        .meta = .{ .tag = "docs/list", .title = &label, .capabilities = &.{"read"} },
        .collection = "docs",
    } }});
    defer service.deinit();
    label[0] = 'X';

    const first: principal.Evidence = .{ .mcp = .{ .transport = .http, .token_ref = "alice" } };
    const alice = try service.open(first);
    defer alice.close();
    const bob = try service.open(.{ .mcp = .{ .transport = .http, .token_ref = "bob" } });
    defer bob.close();
    const impostor = service.bind(try foreign.mint(first));
    try std.testing.expectError(error.Unauthorized, impostor.catalog(gpa, null));
    try std.testing.expectError(error.Unauthorized, impostor.read(gpa, .{ .query = "docs/list" }));
    try std.testing.expectError(error.CapabilityExceeded, bob.read(gpa, .{ .query = "docs/list" }));
    try std.testing.expectEqual(@as(usize, 0), fixture.projection_calls);

    var catalog = try alice.catalog(gpa, null);
    defer catalog.deinit();
    try std.testing.expectEqualStrings("ref/cause", catalog.entries[0].tag);
    try std.testing.expectEqualStrings("Read documents", catalog.entries[1].title);
    try std.testing.expectError(error.InvalidCursor, alice.catalog(gpa, "+2"));

    var page = try alice.read(gpa, .{ .query = "docs/list" });
    defer page.deinit();
    try std.testing.expectEqualStrings("17", page.cursor);
    try std.testing.expectEqualStrings("current row", page.rows[0].string);

    const requested = try parse("{\"ref\":\"private\"}");
    defer requested.deinit();
    try std.testing.expectError(error.Unauthorized, bob.read(gpa, .{ .query = "ref/cause", .params = requested.value }));
    var provenance = try alice.read(gpa, .{ .query = "ref/cause", .params = requested.value });
    defer provenance.deinit();
    try std.testing.expectEqualStrings("synthetic-run", provenance.rows[0].object.get("runId").?.string);
    try std.testing.expectEqualStrings("block-2", provenance.rows[0].object.get("planRef").?.object.get("blockId").?.string);
    try std.testing.expectError(error.InvalidRegistration, service.register(.{ .projection = .{
        .meta = .{ .tag = "docs/list", .title = "Duplicate" },
        .collection = "docs",
    } }));
}

test "catalog cursors count past the built-in descriptor in stable registration order" {
    var fixture: Fixture = .{};
    const digest = crypto.Digest.standard;
    var store: principal.Sessions = .{ .digest = digest, .grants = &.{.{
        .credential_hash = try digest.hash("agent"),
        .door = .incur,
        .session = .{ .subject = "alice", .session = "team", .capabilities = &.{} },
    }} };
    var issuer = try fixture.issuer(&store);
    defer issuer.deinit();
    var service = try fixture.service(&issuer, &.{});
    defer service.deinit();
    for (0..65) |index| {
        var buf: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&buf, "docs/Query{d}", .{index});
        try service.register(.{ .projection = .{ .meta = .{ .tag = path, .title = "Query" }, .collection = "docs" } });
    }
    const caller = try service.open(.{ .incur = .{ .session_file = "agent" } });
    defer caller.close();
    const gpa = std.testing.allocator;
    var first = try caller.catalog(gpa, null);
    defer first.deinit();
    try std.testing.expectEqual(@as(usize, 64), first.entries.len);
    try std.testing.expectEqualStrings("ref/cause", first.entries[0].tag);
    try std.testing.expectEqualStrings("docs/Query62", first.entries[63].tag);
    try std.testing.expectEqualStrings("64", first.next.?);
    var remaining = try caller.catalog(gpa, first.next);
    defer remaining.deinit();
    try std.testing.expectEqual(@as(usize, 2), remaining.entries.len);
    try std.testing.expectEqualStrings("docs/Query64", remaining.entries[1].tag);
    try std.testing.expect(remaining.next == null);
    try std.testing.expectError(error.InvalidCursor, caller.catalog(gpa, "67"));
}
