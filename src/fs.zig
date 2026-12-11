//! Bounded file-route command discovery projections and native invocation.
const std = @import("std");
const routes = @import("fs/routes.zig");
pub const command_line = @import("fs/command_line.zig");
pub const Route = routes.Route;
pub const Kind = routes.Kind;
pub const SchemaRef = routes.SchemaRef;
pub const EffectDeclaration = routes.EffectDeclaration;
pub const CommandTree = routes.Tree;
pub const Normalizer = routes.Normalizer;
pub const FsError = routes.FsError;
pub const FsErrorCode = routes.FsErrorCode;
pub const errorCode = routes.errorCode;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Shape = enum { fields, scalar, markdown_args };

pub const Loaded = struct {
    context: ?*anyopaque,
    name: []const u8,
    model_invocable: bool,
    shape: Shape,
    boolean_flags: []const []const u8 = &.{},
    /// Resolves the projected command schema and authoritatively decodes its input.
    decode: *const fn (?*anyopaque, Allocator, std.Io, Json) FsError!?Json,
    validate_input: *const fn (?*anyopaque, Allocator, std.Io, ?Json) FsError!?Json,
    validate_output: *const fn (?*anyopaque, Allocator, std.Io, ?Json) FsError!?Json,
    encode_output: *const fn (?*anyopaque, Allocator, std.Io, ?Json) FsError!?Json,
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const Loader = struct {
    context: ?*anyopaque,
    load: *const fn (?*anyopaque, Allocator, std.Io, *const Route) FsError!Loaded,
};

pub const FlowInvoker = struct {
    context: ?*anyopaque,
    invoke: *const fn (?*anyopaque, Allocator, std.Io, *const Route, Loaded, ?Json) FsError!?Json,
};

pub const ListedCommand = struct { name: []const u8, description: ?[]const u8 };

pub const ParsedCommand = struct {
    arena: *std.heap.ArenaAllocator,
    route: *const Route,
    argv: []const []const u8,
    input: ?Json,

    pub fn deinit(command: *ParsedCommand) void {
        release(command.arena);
        command.* = undefined;
    }
};

pub const Value = struct {
    arena: *std.heap.ArenaAllocator,
    value: ?Json,

    pub fn deinit(result: *Value) void {
        release(result.arena);
        result.* = undefined;
    }
};

pub const CommandSurface = struct {
    allocator: Allocator,
    io: std.Io,
    tree: *const CommandTree,
    loader: Loader,
    invoker: FlowInvoker,

    /// The caller owns the returned list. The strings borrow the command tree.
    pub fn list(surface: CommandSurface, allocator: Allocator) Allocator.Error![]ListedCommand {
        var list_out: std.ArrayList(ListedCommand) = .empty;
        defer list_out.deinit(allocator);
        for (surface.tree.routes) |route| {
            if (route.isCommandRoute()) try list_out.append(allocator, .{ .name = route.name, .description = route.description });
        }
        return list_out.toOwnedSlice(allocator);
    }

    pub fn parse(surface: CommandSurface, command: []const u8) FsError!ParsedCommand {
        const arena = try own(surface.allocator);
        errdefer release(arena);
        const loaded = try surface.prepare(arena.allocator(), command);
        defer loaded.flow.close(loaded.flow.context, surface.io);
        return .{ .arena = arena, .route = loaded.route, .argv = loaded.argv, .input = loaded.input };
    }

    pub fn execute(surface: CommandSurface, command: []const u8) FsError!Value {
        const arena = try own(surface.allocator);
        errdefer release(arena);
        const allocator = arena.allocator();
        const loaded = try surface.prepare(allocator, command);
        defer loaded.flow.close(loaded.flow.context, surface.io);
        const response = try surface.invoker.invoke(surface.invoker.context, allocator, surface.io, loaded.route, loaded.flow, loaded.input);
        const encoded = try loaded.flow.encode_output(loaded.flow.context, allocator, surface.io, response);
        const value = snapshot(allocator, encoded) catch |err| switch (err) {
            error.DecodeFailed => return error.EncodeFailed,
            else => return err,
        };
        return .{ .arena = arena, .value = value };
    }

    pub fn call(surface: CommandSurface, name: []const u8, request: ?Json) FsError!Value {
        const arena = try own(surface.allocator);
        errdefer release(arena);
        const allocator = arena.allocator();
        const input = try snapshot(allocator, request);
        const tokens = try command_line.splitName(allocator, &.{name});
        const route = try surface.tree.resolveExact(allocator, tokens, .command);
        const flow = try surface.load(allocator, route);
        defer flow.close(flow.context, surface.io);
        const decoded = try flow.validate_input(flow.context, allocator, surface.io, input);
        const response = try surface.invoker.invoke(
            surface.invoker.context,
            allocator,
            surface.io,
            route,
            flow,
            try snapshot(allocator, decoded),
        );
        const output = try flow.validate_output(flow.context, allocator, surface.io, try snapshot(allocator, response));
        return .{ .arena = arena, .value = try snapshot(allocator, output) };
    }

    const Prepared = struct {
        route: *const Route,
        flow: Loaded,
        argv: []const []const u8,
        input: ?Json,
    };

    fn prepare(surface: CommandSurface, allocator: Allocator, command: []const u8) FsError!Prepared {
        const argv = try command_line.lex(allocator, command);
        const tokens = try command_line.splitName(allocator, argv);
        const resolved = try surface.tree.resolve(allocator, tokens, .command);
        const flow = try surface.load(allocator, resolved.route);
        errdefer flow.close(flow.context, surface.io);
        const flags = try command_line.parseFlags(allocator, resolved.rest, flow.boolean_flags);
        const encoded = try assemble(allocator, flow.shape, flags);
        const decoded = try flow.decode(flow.context, allocator, surface.io, encoded);
        return .{ .route = resolved.route, .flow = flow, .argv = argv, .input = try snapshot(allocator, decoded) };
    }

    fn load(surface: CommandSurface, allocator: Allocator, route: *const Route) FsError!Loaded {
        if (route.kind != .module) return error.UnsupportedBody;
        const loaded = try surface.loader.load(surface.loader.context, allocator, surface.io, route);
        errdefer loaded.close(loaded.context, surface.io);
        if (route.model_invocable and !loaded.model_invocable) return error.LoadFailed;
        return loaded;
    }
};

fn assemble(allocator: Allocator, shape: Shape, flags: command_line.ParsedFlags) FsError!Json {
    var result: std.json.ObjectMap = .empty;
    const args = flags.args;
    switch (shape) {
        .fields => if (args.len != 0) try result.put(allocator, "args", try argumentArray(allocator, args)),
        .scalar => {
            if (args.len != 0) try result.put(allocator, "input", .{ .string = args[0] });
            if (args.len > 1) try result.put(allocator, "args", try argumentArray(allocator, args[1..]));
        },
        .markdown_args => try result.put(allocator, "args", .{ .string = try std.mem.join(allocator, " ", args) }),
    }
    var it = flags.options.iterator();
    while (it.next()) |entry| {
        const original = entry.key_ptr.*;
        const name = if (shape == .scalar and result.contains(original)) try std.mem.concat(allocator, u8, &.{ "--", original }) else original;
        try result.put(allocator, name, entry.value_ptr.*);
    }
    return .{ .object = result };
}

fn argumentArray(allocator: Allocator, args: []const []const u8) Allocator.Error!Json {
    var result = try std.json.Array.initCapacity(allocator, args.len);
    for (args) |arg| result.appendAssumeCapacity(.{ .string = arg });
    return .{ .array = result };
}

fn snapshot(allocator: Allocator, value: ?Json) FsError!?Json {
    return if (value) |json| try routes.snapshotJson(allocator, json) else null;
}

fn own(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

fn release(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

test "command surface delays loading, refuses a newly hidden route, and injects invocation" {
    const Probe = struct {
        loads: u16 = 0,
        calls: u16 = 0,
        releases: u16 = 0,
        visible: bool = true,

        fn self(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }

        fn load(context: ?*anyopaque, _: Allocator, _: std.Io, route: *const Route) FsError!Loaded {
            const probe = self(context);
            probe.loads += 1;
            if (!std.mem.eql(u8, route.name, "flows/review")) return error.LoadFailed;
            return .{
                .context = context,
                .name = "fixture",
                .model_invocable = probe.visible,
                .shape = .fields,
                .boolean_flags = &.{"force"},
                .decode = decode,
                .validate_input = validate,
                .validate_output = validate,
                .encode_output = validate,
                .close = close,
            };
        }

        fn decode(_: ?*anyopaque, _: Allocator, _: std.Io, value: Json) FsError!?Json {
            const force = value.object.get("force") orelse return error.DecodeFailed;
            const args = value.object.get("args") orelse return error.DecodeFailed;
            if (force != .bool or !force.bool or args != .array or args.array.items.len != 1) return error.DecodeFailed;
            return args.array.items[0];
        }

        fn validate(_: ?*anyopaque, _: Allocator, _: std.Io, value: ?Json) FsError!?Json {
            return value;
        }

        fn close(context: ?*anyopaque, _: std.Io) void {
            self(context).releases += 1;
        }

        fn invoke(context: ?*anyopaque, _: Allocator, _: std.Io, _: *const Route, _: Loaded, value: ?Json) FsError!?Json {
            self(context).calls += 1;
            return value;
        }
    };

    const allocator = std.testing.allocator;
    const route: Route = .{
        .name = "flows/review",
        .segments = &.{ "flows", "review" },
        .kind = .module,
        .source_path = "/project/review",
        .input = .None,
        .output = .None,
        .effects = .{ .mode = .hermetic, .onConflict = .fail, .tier = .sealed },
        .model_invocable = true,
    };
    var hidden = route;
    hidden.name = "flows/private";
    hidden.segments = &.{ "flows", "private" };
    hidden.kind = .markdown;
    var tree = try CommandTree.init(allocator, .native, &.{ hidden, route });
    defer tree.deinit();
    var probe: Probe = .{};
    const surface: CommandSurface = .{
        .allocator = allocator,
        .io = std.testing.io,
        .tree = &tree,
        .loader = .{ .context = &probe, .load = Probe.load },
        .invoker = .{ .context = &probe, .invoke = Probe.invoke },
    };
    const list = try surface.list(allocator);
    defer allocator.free(list);
    try std.testing.expectEqual(@as(usize, 1), list.len);
    try std.testing.expectEqual(@as(u16, 0), probe.loads);
    try std.testing.expectError(error.UnknownCommand, surface.parse("flows/private"));
    var parsed = try surface.parse("flows/review --force 'staging 1'");
    defer parsed.deinit();
    try std.testing.expectEqualStrings("staging 1", parsed.input.?.string);
    try std.testing.expectEqual(@as(u16, 0), probe.calls);
    var run = try surface.execute("flows review --force '$(literal)'");
    defer run.deinit();
    try std.testing.expectEqualStrings("$(literal)", run.value.?.string);
    var exact = try surface.call("flows/review", .{ .string = "direct" });
    defer exact.deinit();
    try std.testing.expectEqualStrings("direct", exact.value.?.string);
    probe.visible = false;
    try std.testing.expectError(error.LoadFailed, surface.execute("flows/review --force here"));
    try std.testing.expectEqual(@as(u16, 4), probe.loads);
    try std.testing.expectEqual(@as(u16, 4), probe.releases);
    try std.testing.expectEqual(@as(u16, 2), probe.calls);
}

test {
    _ = routes;
    _ = command_line;
}
