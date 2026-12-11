//! Scoped external signals and first-writer-wins human answers.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const deferred = @import("../durable_deferred.zig");
const json = @import("../rpc/json.zig");
const routing = @import("routing.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Address = deferred.Address;
pub const Error = Allocator.Error || Io.Cancelable || error{
    InputUnavailable,
    InvalidInputState,
    InputScopeMismatch,
    InputSourceChanged,
    InputCommitUncertain,
    InvalidSignal,
};
pub const max_waiting_token = 32 * 1024;
pub const max_answer_bytes = 256 * 1024;

pub const Action = enum { signal, answer };
pub const AccessDecision = union(enum) {
    allowed: ?[]const u8,
    denied,
};

pub const AccessRequest = struct {
    namespace: []const u8,
    execution_id: []const u8,
    action: Action,
    name: []const u8,
    proof: ?*const anyopaque,
};

/// In addition to object authority, a host authorizes the concrete signal
/// name or human task. An allowed decision may supply the verified principal
/// used by a question's own allow-list.
pub const InputAccess = struct {
    context: ?*anyopaque,
    /// The verified principal may borrow the supplied request allocator.
    authorize: *const fn (?*anyopaque, Allocator, Io, AccessRequest) Error!AccessDecision,
};

pub const Store = struct {
    context: ?*anyopaque,
    /// Returns a caller-owned token observed at the open approval.
    waiting: *const fn (?*anyopaque, Allocator, Io, []const u8) Error!?[]u8,
    /// The approval check, first-writer completion and durable evidence
    /// belong to one transaction.
    put: *const fn (?*anyopaque, Allocator, Io, Delivery) Error!Status,
};

pub const Inputs = struct {
    store: Store,
    access: InputAccess,
    registered_flows: []const []const u8,

    pub fn registered(inputs: Inputs, flow: []const u8) bool {
        for (inputs.registered_flows) |name| if (std.mem.eql(u8, name, flow)) return true;
        return false;
    }
};

pub const Status = enum { completed, existing, not_waiting };
pub const Delivery = struct {
    address: Address,
    value: union(enum) {
        signal,
        answer: struct { token: []const u8, principal: ?[]const u8, json: []const u8 },
    },
};

/// Returns the task portion of a canonical WaitFor attempt name.
pub fn taskFromDeferred(name: []const u8) ?[]const u8 {
    const prefix = "WaitFor/";
    if (!std.mem.startsWith(u8, name, prefix)) return null;
    const sep = std.mem.lastIndexOfScalar(u8, name, '#') orelse return null;
    if (sep <= prefix.len or sep + 1 == name.len) return null;
    const suffix = name[sep + 1 ..];
    if (suffix[0] == '0') return null;
    for (suffix) |digit| if (!std.ascii.isDigit(digit)) return null;
    const attempt = std.fmt.parseInt(u64, suffix, 10) catch return null;
    if (attempt == 0 or attempt > json.max_safe_integer) return null;
    return name[prefix.len..sep];
}

pub fn parseToken(allocator: Allocator, token: []const u8) Error!?deferred.TokenParsed {
    return deferred.TokenParsed.parse(allocator, token) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

pub fn exactToken(allocator: Allocator, address: Address, token: []const u8) Error!bool {
    const encoded = address.encode(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer allocator.free(encoded);
    return std.mem.eql(u8, token, encoded);
}

pub fn validAddress(address: Address) bool {
    return routing.identifier(address.flow_name) and routing.identifier(address.execution_id) and
        routing.identifier(address.deferred_name);
}

/// The task interprets JSON against its own question after durable delivery.
/// Returns null when the input exceeds the HumanTask JSON boundary.
pub fn encodeAnswer(allocator: Allocator, value: json.Json) Allocator.Error!?[]u8 {
    var admitted = try bounded.admit(allocator, value, .{
        .max_bytes = max_answer_bytes,
        .max_depth = 64,
        .max_members = 10_000,
        .max_nodes = 10_000,
        .max_string_bytes = 128 * 1024,
        .max_key_bytes = 4 * 1024,
    }, .{});
    defer admitted.deinit();
    if (admitted != .ok) return null;
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeAll(success_prefix) catch return error.OutOfMemory;
    writeValue(allocator, &output.writer, admitted.ok.value) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return null,
    };
    output.writer.writeByte('}') catch return error.OutOfMemory;
    return try output.toOwnedSlice();
}

const success_prefix = "{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":";
pub const signal_exit = success_prefix ++ "null}";

/// Admitted values already have bounded depth and ECMAScript own-key order.
fn writeValue(allocator: Allocator, writer: *Io.Writer, value: json.Json) canonical.CanonicalError!void {
    switch (value) {
        .array => |array| {
            try writer.writeByte('[');
            for (array.items, 0..) |member, index| {
                if (index != 0) try writer.writeByte(',');
                try writeValue(allocator, writer, member);
            }
            try writer.writeByte(']');
        },
        .object => |object| {
            try writer.writeByte('{');
            for (object.keys(), object.values(), 0..) |key, member, index| {
                if (index != 0) try writer.writeByte(',');
                try std.json.Stringify.encodeJsonString(key, .{}, writer);
                try writer.writeByte(':');
                try writeValue(allocator, writer, member);
            }
            try writer.writeByte('}');
        },
        else => try canonical.write(allocator, writer, value),
    }
}

test "human attempt names use the last separator and a canonical positive safe integer" {
    try std.testing.expectEqualStrings("release#us", taskFromDeferred("WaitFor/release#us#3").?);
    try std.testing.expectEqualStrings("release", taskFromDeferred("WaitFor/release#9007199254740991").?);
    for ([_][]const u8{
        "release#1",           "WaitFor/release",                  "WaitFor/release#0",      "WaitFor/release#01", "WaitFor/release#+1",
        "WaitFor/release#1e1", "WaitFor/release#9007199254740992", "DurableQueue/release#1",
    }) |name| try std.testing.expect(taskFromDeferred(name) == null);
}

test "answer bytes match Effect Exit and JavaScript JSON number and key order" {
    const allocator = std.testing.allocator;
    const source = "{\"z\":[-0.0,1.25,1e-6,1e21],\"11\":true,\"2\":false,\"b\":null,\"a\":\"✓\"}";
    const parsed = try std.json.parseFromSlice(json.Json, allocator, source, .{});
    defer parsed.deinit();
    const bytes = (try encodeAnswer(allocator, parsed.value)) orelse return error.TestUnexpectedResult;
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings(
        "{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":{\"2\":false,\"11\":true,\"z\":[0,1.25,0.000001,1e+21],\"b\":null,\"a\":\"✓\"}}",
        bytes,
    );
}
