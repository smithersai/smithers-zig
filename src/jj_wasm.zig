//! JSON wire contract shared by the Jujutsu WASI reactor and its host.
const std = @import("std");
const json = @import("rpc/json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const reactor = @import("jj_wasm_reactor.zig");
pub const render = @import("jj_wasm/render.zig");
pub const simple = @import("jj_wasm/simple.zig");
pub const tree_engine = @import("jj_wasm/tree_engine.zig");
pub const max_request_bytes = 1024 * 1024;
pub const max_response_bytes = 16 * 1024 * 1024;
pub const OpErrorCode = enum { conflict, invalid_ref, unknown };
pub const HostError = Allocator.Error || Io.Cancelable;

pub const Request = struct {
    root: []const u8,
    operation: Operation,

    pub const Operation = union(enum) {
        init,
        snapshot: struct { message: ?[]const u8 },
        restore: struct { changeId: []const u8 },
        diff: struct { from: []const u8, to: []const u8 },
        workspaceAdd: struct { name: []const u8, path: []const u8 },
        workspaceForget: struct { name: []const u8 },
        status,
        opRestore: struct { operationId: []const u8 },
    };

    pub fn decode(input: json.Json) error{InvalidPayload}!Request {
        const object = try json.object(input);
        const raw = try json.field(object, "op");
        const kind = std.meta.stringToEnum(std.meta.Tag(Operation), raw) orelse return error.InvalidPayload;
        const root = try json.field(object, "root");
        if (!absolutePath(root)) return error.InvalidPayload;
        const operation: Operation = switch (kind) {
            .init => .init,
            .snapshot => .{ .snapshot = .{ .message = if (object.contains("message")) try json.nullable(object, "message") else null } },
            .restore => .{ .restore = .{ .changeId = try member(object, "changeId") } },
            .diff => .{ .diff = .{ .from = try member(object, "from"), .to = try member(object, "to") } },
            .workspaceAdd => workspace: {
                const path = try json.field(object, "path");
                if (!absolutePath(path)) return error.InvalidPayload;
                break :workspace .{ .workspaceAdd = .{ .name = try member(object, "name"), .path = path } };
            },
            .workspaceForget => .{ .workspaceForget = .{ .name = try member(object, "name") } },
            .status => .status,
            .opRestore => .{ .opRestore = .{ .operationId = try member(object, "operationId") } },
        };
        return .{ .root = root, .operation = operation };
    }

    /// For display only. The host receives typed arguments through `Operation`.
    pub fn command(request: Request, allocator: Allocator) Allocator.Error![]const u8 {
        return switch (request.operation) {
            .init => "jj init",
            .snapshot => "jj snapshot",
            .restore => |args| std.fmt.allocPrint(allocator, "jj restore --from {s}", .{args.changeId}),
            .diff => |args| std.fmt.allocPrint(allocator, "jj diff --from {s} --to {s} --git", .{ args.from, args.to }),
            .workspaceAdd => |args| std.fmt.allocPrint(allocator, "jj workspace add --name {s} {s}", .{ args.name, args.path }),
            .workspaceForget => |args| std.fmt.allocPrint(allocator, "jj workspace forget {s}", .{args.name}),
            .status => "jj status",
            .opRestore => |args| std.fmt.allocPrint(allocator, "jj op restore {s}", .{args.operationId}),
        };
    }
};

pub const Payload = union(enum) {
    unit,
    snapshot: struct { commitId: []const u8, changeId: []const u8, operationId: []const u8 },
    diff: struct { diff: []const u8 },
    status: struct { status: []const u8 },

    fn matches(payload: Payload, operation: Request.Operation) bool {
        return switch (operation) {
            .snapshot => payload == .snapshot,
            .diff => payload == .diff,
            .status => payload == .status,
            else => payload == .unit,
        };
    }

    pub fn jsonStringify(payload: Payload, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (payload) {
            .unit => try stream.write(@as(json.Json, .{ .object = .empty })),
            inline else => |value| try stream.write(value),
        }
    }
};

pub const OpError = struct { code: OpErrorCode, message: []const u8 };
pub const Result = union(enum) { ok: Payload, err: OpError };

pub const Authority = struct {
    context: ?*anyopaque,
    /// The host checks the requested root and operation, including workspace
    /// destinations, against its preopened or pinned directories.
    admit: *const fn (?*anyopaque, Io, Request) HostError!bool,
};

pub const Engine = struct {
    context: ?*anyopaque,
    /// Own the repository transaction here. Returned strings borrow the
    /// supplied request arena through response serialization.
    apply: *const fn (?*anyopaque, Allocator, Io, Request) HostError!Result,
};

pub const Call = struct {
    authority: Authority,
    engine: Engine,

    /// Returns an owned UTF-8 JSON response. Oversized or malformed input
    /// produces a refusal without passing user-controlled data to the engine.
    pub fn callJson(call: Call, allocator: Allocator, io: Io, bytes: []const u8) HostError![]u8 {
        try io.checkCancel();
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var parsed = json.parse(scratch, bytes, .{ .max_frame = max_request_bytes, .max_depth = 16, .max_tokens = max_request_bytes }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return failed(allocator, "jj", .{ .code = .unknown, .message = "jj: malformed request" }),
        };
        defer parsed.deinit();
        const request = Request.decode(parsed.value) catch
            return failed(allocator, "jj", .{ .code = .unknown, .message = "jj: malformed request" });
        if (!try call.authority.admit(call.authority.context, io, request))
            return failed(allocator, try request.command(scratch), .{ .code = .unknown, .message = "repository operation denied" });
        const verdict = try call.engine.apply(call.engine.context, scratch, io, request);
        return switch (verdict) {
            .ok => |payload| if (payload.matches(request.operation) and bounded(payload))
                std.json.Stringify.valueAlloc(allocator, .{ .ok = payload }, .{})
            else
                failed(allocator, try request.command(scratch), .{ .code = .unknown, .message = "repository operation returned an invalid response" }),
            .err => |fault| failed(allocator, try request.command(scratch), fault),
        };
    }
};

pub const Buffer = struct {
    pointer: u32,
    len: u32,

    pub fn pack(buffer: Buffer) u64 {
        if (buffer.pointer == 0 or buffer.len == 0) return 0;
        return (@as(u64, buffer.pointer) << 32) | buffer.len;
    }

    pub fn unpack(value: u64, memory_length: u64) ?Buffer {
        const pointer: u32 = @truncate(value >> 32);
        const len: u32 = @truncate(value);
        if (pointer == 0 or len == 0 or @as(u64, pointer) + len > @min(memory_length, 1 << 32)) return null;
        return .{ .pointer = pointer, .len = len };
    }
};

fn absolutePath(path: []const u8) bool {
    if (path.len == 0 or path.len > 65_536 or path[0] != '/' or std.mem.findScalar(u8, path, 0) != null) return false;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |part| if (std.mem.eql(u8, part, "..")) return false;
    return true;
}

fn member(object: json.Object, key: []const u8) error{InvalidPayload}![]const u8 {
    const value = try json.field(object, key);
    if (value.len == 0 or value.len > 65_536 or std.mem.findScalar(u8, value, 0) != null) return error.InvalidPayload;
    return value;
}

fn bounded(payload: Payload) bool {
    var remaining: usize = max_response_bytes - 256;
    switch (payload) {
        .unit => {},
        .snapshot => |value| {
            if (!spend(&remaining, value.commitId) or !spend(&remaining, value.changeId) or !spend(&remaining, value.operationId)) return false;
        },
        .diff => |value| if (!spend(&remaining, value.diff)) return false,
        .status => |value| if (!spend(&remaining, value.status)) return false,
    }
    return true;
}

fn spend(remaining: *usize, text: []const u8) bool {
    const count = @import("bounded_json.zig").encodedStringBytes(text, remaining.*) orelse return false;
    remaining.* -= count;
    return true;
}

fn failed(allocator: Allocator, command: []const u8, fault: OpError) Allocator.Error![]u8 {
    var remaining: usize = max_response_bytes - 256;
    const safe = if (spend(&remaining, command) and spend(&remaining, fault.message)) fault.message else "repository operation failed";
    return std.json.Stringify.valueAlloc(allocator, .{ .err = .{
        .code = @tagName(fault.code),
        .message = safe,
        .command = command,
    } }, .{});
}

test "Jujutsu reactor wire preserves the eight request and result variants" {
    const Fixture = struct {
        calls: usize = 0,

        fn admit(_: ?*anyopaque, _: Io, request: Request) HostError!bool {
            return std.mem.eql(u8, request.root, "/repo");
        }

        fn apply(context: ?*anyopaque, _: Allocator, _: Io, request: Request) HostError!Result {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return .{ .err = .{ .code = .unknown, .message = "missing host" } }));
            fixture.calls += 1;
            return switch (request.operation) {
                .snapshot => .{ .ok = .{ .snapshot = .{ .commitId = "c雪", .changeId = "z", .operationId = "op" } } },
                .diff => .{ .ok = .{ .diff = .{ .diff = "quote\"\n\x00 雪" } } },
                .status => .{ .ok = .{ .status = .{ .status = "A 雪\n" } } },
                .restore => .{ .err = .{ .code = .invalid_ref, .message = "missing revision" } },
                else => .{ .ok = .unit },
            };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const call: Call = .{ .authority = .{ .context = null, .admit = Fixture.admit }, .engine = .{ .context = &fixture, .apply = Fixture.apply } };
    const cases = [_]struct { raw: []const u8, answer: []const u8 }{
        .{ .raw = "{\"op\":\"init\",\"root\":\"/repo\"}", .answer = "{\"ok\":{}}" },
        .{ .raw = "{\"op\":\"snapshot\",\"root\":\"/repo\",\"message\":null}", .answer = "{\"ok\":{\"commitId\":\"c雪\",\"changeId\":\"z\",\"operationId\":\"op\"}}" },
        .{ .raw = "{\"op\":\"restore\",\"root\":\"/repo\",\"changeId\":\"gone\"}", .answer = "{\"err\":{\"code\":\"invalid_ref\",\"message\":\"missing revision\",\"command\":\"jj restore --from gone\"}}" },
        .{ .raw = "{\"op\":\"diff\",\"root\":\"/repo\",\"from\":\"x\",\"to\":\"y\"}", .answer = "{\"ok\":{\"diff\":\"quote\\\"\\n\\u0000 雪\"}}" },
        .{ .raw = "{\"op\":\"workspaceAdd\",\"root\":\"/repo\",\"name\":\"new lane\",\"path\":\"/work/雪\"}", .answer = "{\"ok\":{}}" },
        .{ .raw = "{\"op\":\"workspaceForget\",\"root\":\"/repo\",\"name\":\"new lane\"}", .answer = "{\"ok\":{}}" },
        .{ .raw = "{\"op\":\"status\",\"root\":\"/repo\"}", .answer = "{\"ok\":{\"status\":\"A 雪\\n\"}}" },
        .{ .raw = "{\"op\":\"opRestore\",\"root\":\"/repo\",\"operationId\":\"abc\"}", .answer = "{\"ok\":{}}" },
    };
    for (cases) |entry| {
        const reply = try call.callJson(allocator, io, entry.raw);
        defer allocator.free(reply);
        try std.testing.expectEqualStrings(entry.answer, reply);
    }
    const refused = try call.callJson(allocator, io, "{\"op\":\"status\",\"root\":\"/different\"}");
    defer allocator.free(refused);
    try std.testing.expectEqualStrings("{\"err\":{\"code\":\"unknown\",\"message\":\"repository operation denied\",\"command\":\"jj status\"}}", refused);
    const invalid = try call.callJson(allocator, io, "{\"op\":\"workspaceAdd\",\"root\":\"/repo\",\"name\":\"new\",\"path\":\"/repo/../escape\"}");
    defer allocator.free(invalid);
    try std.testing.expectEqualStrings("{\"err\":{\"code\":\"unknown\",\"message\":\"jj: malformed request\",\"command\":\"jj\"}}", invalid);
    try std.testing.expectEqual(cases.len, fixture.calls);
}

test "Jujutsu reactor response pointers use the pinned 32-bit packing law" {
    _ = reactor;
    _ = render;
    _ = tree_engine;
    _ = simple;
    const buffer: Buffer = .{ .pointer = 120, .len = 32 };
    try std.testing.expectEqual(@as(u64, 515_396_075_552), buffer.pack());
    try std.testing.expectEqual(buffer, Buffer.unpack(buffer.pack(), 152).?);
    try std.testing.expect(Buffer.unpack(buffer.pack(), 151) == null);
    try std.testing.expect(Buffer.unpack(0, 152) == null);
    try std.testing.expect(Buffer.unpack((@as(u64, 0xfffffff0) << 32) | 32, 1 << 33) == null);
}
