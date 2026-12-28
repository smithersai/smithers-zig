//! Named durable deferred addresses and first-writer-wins completion.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const storage = @import("engine_store.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const base64 = std.base64.url_safe_no_pad;
const max_token = 32 * 1024;

pub const TokenInvalid = error{ MalformedToken, DeferredMismatch };
pub const DeferredError = TokenInvalid || storage.StoreError || error{InvalidCompletion};

pub const Address = struct {
    flow_name: []const u8,
    execution_id: []const u8,
    deferred_name: []const u8,

    pub fn encode(address: Address, allocator: Allocator) DeferredError![]u8 {
        const fields = [3][]const u8{ address.flow_name, address.execution_id, address.deferred_name };
        for (fields) |field| {
            if (field.len > max_token or !std.unicode.utf8ValidateSlice(field)) return error.MalformedToken;
        }
        const json = try std.json.Stringify.valueAlloc(allocator, fields, .{});
        defer allocator.free(json);
        const len = base64.Encoder.calcSize(json.len);
        if (len > max_token) return error.MalformedToken;
        const result = try allocator.alloc(u8, len);
        _ = base64.Encoder.encode(result, json);
        return result;
    }
};

// The default []const u8 decoder also accepts JSON arrays of bytes.
const TokenString = struct {
    bytes: []const u8,

    pub fn jsonParse(allocator: Allocator, source: anytype, options: std.json.ParseOptions) !TokenString {
        if (try source.peekNextTokenType() != .string) return error.UnexpectedToken;
        return .{ .bytes = try std.json.innerParse([]const u8, allocator, source, options) };
    }
};

/// An address token is unsigned. Authority to complete a run belongs to the caller's service boundary.
pub const TokenParsed = struct {
    address: Address,
    parsed: std.json.Parsed([3][]const u8),

    /// Decodes exactly three JSON strings, owned by the result until deinit.
    pub fn parse(allocator: Allocator, token: []const u8) DeferredError!TokenParsed {
        if (token.len > max_token) return error.MalformedToken;
        const size = base64.Decoder.calcSizeForSlice(token) catch return error.MalformedToken;
        const json = try allocator.alloc(u8, size);
        defer allocator.free(json);
        base64.Decoder.decode(json, token) catch return error.MalformedToken;
        const parsed = std.json.parseFromSlice([3]TokenString, allocator, json, .{
            .allocate = .alloc_always,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedToken,
        };
        const fields = [3][]const u8{ parsed.value[0].bytes, parsed.value[1].bytes, parsed.value[2].bytes };
        const flow, const execution, const name = fields;
        return .{
            .address = .{ .flow_name = flow, .execution_id = execution, .deferred_name = name },
            .parsed = .{ .arena = parsed.arena, .value = fields },
        };
    }

    pub fn deinit(token: *TokenParsed) void {
        token.parsed.deinit();
        token.* = undefined;
    }
};

pub const Deferred = struct {
    name: []const u8,

    pub fn tokenFromExecutionId(deferred: Deferred, allocator: Allocator, flow: []const u8, id: []const u8) DeferredError![]u8 {
        const address: Address = .{ .flow_name = flow, .execution_id = id, .deferred_name = deferred.name };
        return address.encode(allocator);
    }
};

pub const RunRegistry = struct {
    context: ?*anyopaque,
    exists: *const fn (?*anyopaque, std.Io, Address) DeferredError!bool,
};

pub const CompletionStatus = enum { completed, existing, not_found };

pub const Service = struct {
    allocator: Allocator,
    io: std.Io,
    store: storage.Store,
    digest: crypto.Digest,
    runs: RunRegistry,

    /// Commits one encoded Exit. A later completion never replaces the earlier value.
    pub fn complete(service: Service, address: Address, exit: Json) DeferredError!CompletionStatus {
        try checkAddress(address);
        if (!try service.runs.exists(service.runs.context, service.io, address)) return .not_found;
        const id = try service.key(address);
        const encoded = canonical.serialize(service.allocator, exit) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidCompletion,
        };
        defer service.allocator.free(encoded);
        _ = service.store.commit(service.allocator, service.io, &id, null, encoded) catch |err| switch (err) {
            error.RevisionConflict => return .existing,
            else => |other| return other,
        };
        return .completed;
    }

    pub fn completeToken(service: Service, deferred: Deferred, token: []const u8, exit: Json) DeferredError!CompletionStatus {
        var decoded = try TokenParsed.parse(service.allocator, token);
        defer decoded.deinit();
        if (!std.mem.eql(u8, decoded.address.deferred_name, deferred.name)) return error.DeferredMismatch;
        return service.complete(decoded.address, exit);
    }

    /// Returns a detached Exit encoded as JSON from the store.
    pub fn result(service: Service, address: Address) DeferredError!?storage.Snapshot {
        try checkAddress(address);
        const id = try service.key(address);
        return service.store.load(service.allocator, service.io, &id);
    }

    fn key(service: Service, address: Address) DeferredError![73]u8 {
        const token = try address.encode(service.allocator);
        defer service.allocator.free(token);
        const digest = service.digest.digest(token) catch return error.StoreUnavailable;
        return "deferred/".* ++ digest;
    }
};

fn checkAddress(address: Address) DeferredError!void {
    if (address.flow_name.len == 0 or address.execution_id.len == 0 or address.deferred_name.len == 0) {
        return error.MalformedToken;
    }
}

test "deferred tokens retain the original base64url JSON tuple encoding" {
    const allocator = std.testing.allocator;
    const address: Address = .{ .flow_name = "flow", .execution_id = "run-1", .deferred_name = "defer" };
    const token = try address.encode(allocator);
    defer allocator.free(token);
    try std.testing.expectEqualStrings("WyJmbG93IiwicnVuLTEiLCJkZWZlciJd", token);
    var decoded = try TokenParsed.parse(allocator, token);
    defer decoded.deinit();
    try std.testing.expectEqualStrings(address.flow_name, decoded.address.flow_name);
    try std.testing.expectEqualStrings(address.execution_id, decoded.address.execution_id);
    try std.testing.expectEqualStrings(address.deferred_name, decoded.address.deferred_name);
    try std.testing.expectError(error.MalformedToken, TokenParsed.parse(allocator, "bad!"));
}

test "deferred token tuple fields must be JSON strings" {
    const invalid = [_][]const u8{
        "[[102],\"r\",\"g\"]",
        "[\"f\",[114],\"g\"]",
        "[\"f\",\"r\",[103]]",
    };
    for (invalid) |json| {
        var buf: [64]u8 = undefined;
        const token = base64.Encoder.encode(&buf, json);
        var result = TokenParsed.parse(std.testing.allocator, token);
        defer if (result) |*decoded| decoded.deinit() else |_| {};
        try std.testing.expectError(error.MalformedToken, result);
    }
}

test "deferred tokens own decoded strings and release partial allocations" {
    const Fixture = struct {
        fn roundTrip(allocator: Allocator) !void {
            const address: Address = .{ .flow_name = "flow\n", .execution_id = "run-1", .deferred_name = "gate\"2" };
            const token = try address.encode(allocator);
            defer allocator.free(token);
            var decoded = try TokenParsed.parse(allocator, token);
            defer decoded.deinit();
            try std.testing.expectEqualStrings(address.flow_name, decoded.address.flow_name);
            try std.testing.expectEqualStrings(address.execution_id, decoded.address.execution_id);
            try std.testing.expectEqualStrings(address.deferred_name, decoded.address.deferred_name);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.roundTrip, .{});
}

test "deferred completion is first writer wins across store reopens and scoped to a run" {
    const Harness = struct {
        fn exists(_: ?*anyopaque, _: std.Io, address: Address) DeferredError!bool {
            return std.mem.eql(u8, address.execution_id, "run-1");
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const storage_adapter: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var service: Service = .{
        .allocator = allocator,
        .io = io,
        .store = storage_adapter.service(),
        .digest = .standard,
        .runs = .{ .context = null, .exists = Harness.exists },
    };
    const address: Address = .{ .flow_name = "flow", .execution_id = "run-1", .deferred_name = "gate" };
    const gate: Deferred = .{ .name = "gate" };
    const token = try gate.tokenFromExecutionId(allocator, "flow", "run-1");
    defer allocator.free(token);
    try std.testing.expectEqual(.completed, try service.completeToken(gate, token, .{ .integer = 10 }));
    const reopened: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    service.store = reopened.service();
    try std.testing.expectEqual(.existing, try service.complete(address, .{ .integer = 20 }));
    try std.testing.expectError(error.DeferredMismatch, service.completeToken(.{ .name = "other" }, token, .null));
    var stored = (try service.result(address)).?;
    defer stored.deinit(allocator);
    try std.testing.expectEqualStrings("10", stored.bytes);
    var missing = address;
    missing.execution_id = "other";
    try std.testing.expectEqual(.not_found, try service.complete(missing, .null));
}
