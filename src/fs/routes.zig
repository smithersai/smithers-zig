//! Immutable file-route metadata and longest-prefix lookup.
const std = @import("std");
const bounded_json = @import("../bounded_json.zig");
const capability = @import("../capability.zig");
const resource = @import("../capability/resource.zig");
const nfc = @import("../unicode_nfc.zig");
const arguments = @import("command_line.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const max_routes = 256;
pub const max_total_segments = 4096;
pub const max_route_depth = 64;
pub const max_segment_length = 255;
pub const max_route_name_length = 4096;
pub const max_path_length = 16384;
pub const max_capabilities = 256;

pub const FsErrorCode = enum {
    root_missing,
    read_failed,
    invalid_root,
    discovery_failed,
    parse_failed,
    unknown_command,
    duplicate_route,
    invalid_route,
    resource_limit,
    load_failed,
    unsupported_body,
    unsupported_schema,
    decode_failed,
    encode_failed,
    invocation_unavailable,
};

pub const FsError = Allocator.Error || std.Io.Cancelable || error{
    RootMissing,
    ReadFailed,
    InvalidRoot,
    DiscoveryFailed,
    ParseFailed,
    UnknownCommand,
    DuplicateRoute,
    InvalidRoute,
    ResourceLimit,
    LoadFailed,
    UnsupportedBody,
    UnsupportedSchema,
    DecodeFailed,
    EncodeFailed,
    InvocationUnavailable,
};

pub fn errorCode(err: FsError) ?FsErrorCode {
    return switch (err) {
        error.RootMissing => .root_missing,
        error.ReadFailed => .read_failed,
        error.InvalidRoot => .invalid_root,
        error.DiscoveryFailed => .discovery_failed,
        error.ParseFailed => .parse_failed,
        error.UnknownCommand => .unknown_command,
        error.DuplicateRoute => .duplicate_route,
        error.InvalidRoute => .invalid_route,
        error.ResourceLimit => .resource_limit,
        error.LoadFailed => .load_failed,
        error.UnsupportedBody => .unsupported_body,
        error.UnsupportedSchema => .unsupported_schema,
        error.DecodeFailed => .decode_failed,
        error.EncodeFailed => .encode_failed,
        error.InvocationUnavailable => .invocation_unavailable,
        error.OutOfMemory, error.Canceled => null,
    };
}

pub const Normalizer = struct {
    context: ?*anyopaque,
    normalize: *const fn (?*anyopaque, Allocator, []const u8) nfc.Error![]u8,

    pub const native: Normalizer = .{ .context = null, .normalize = standard };

    fn standard(_: ?*anyopaque, allocator: Allocator, value: []const u8) nfc.Error![]u8 {
        return nfc.normalize(allocator, value);
    }
};

pub const Kind = enum { module, markdown, skill };
pub const Placement = enum { client, local, sandbox, remote };
pub const SchemaRef = union(enum) {
    MarkdownArgs,
    MarkdownOutput,
    None,
    Module: struct { path: []const u8, field: enum { input, output } },
    Inline: Json,
};

pub const EffectDeclaration = struct {
    reads: []const []const u8 = &.{},
    writes: []const []const u8 = &.{},
    mode: enum { hermetic, expected },
    onConflict: enum { serialize, lane, fail },
    tier: capability.EffectTier,
};

pub const Route = struct {
    name: []const u8,
    segments: []const []const u8,
    kind: Kind,
    source_path: []const u8,
    description: ?[]const u8 = null,
    input: SchemaRef,
    output: SchemaRef,
    capabilities: []const []const u8 = &.{},
    effects: EffectDeclaration,
    model_invocable: bool,
    placement: ?Placement = null,
    ui: ?[]const u8 = null,

    pub fn isCommandRoute(route: Route) bool {
        return route.kind == .module and route.model_invocable;
    }

    fn copy(route: Route, owned: Allocator, normalizer: Normalizer) FsError!Route {
        if (route.segments.len == 0 or route.segments.len > max_route_depth) return error.InvalidRoute;
        if (!validText(route.name, max_route_name_length)) return error.InvalidRoute;
        const segments = try owned.alloc([]const u8, route.segments.len);
        for (route.segments, segments) |text, *segment| {
            if (!validSegment(text)) return error.InvalidRoute;
            segment.* = try normalize(normalizer, owned, text);
            if (!validSegment(segment.*)) return error.InvalidRoute;
        }
        const name = try normalize(normalizer, owned, route.name);
        const joined = try std.mem.join(owned, "/", segments);
        defer owned.free(joined);
        if (!validText(name, max_route_name_length) or !std.mem.eql(u8, name, joined) or
            !validText(route.source_path, max_path_length) or !isAbsolutePath(route.source_path))
            return error.InvalidRoute;
        return .{
            .name = name,
            .segments = segments,
            .kind = route.kind,
            .source_path = try owned.dupe(u8, route.source_path),
            .description = if (route.description) |text| try copyText(owned, text) else null,
            .input = try copySchema(owned, route.input),
            .output = try copySchema(owned, route.output),
            .capabilities = try copyPaths(owned, route.capabilities),
            .effects = .{
                .reads = try copyPaths(owned, route.effects.reads),
                .writes = try copyPaths(owned, route.effects.writes),
                .mode = route.effects.mode,
                .onConflict = route.effects.onConflict,
                .tier = route.effects.tier,
            },
            .model_invocable = route.model_invocable,
            .placement = route.placement,
            .ui = if (route.ui) |path| try copyText(owned, path) else null,
        };
    }
};

const Node = struct {
    route: ?*const Route = null,
    children: std.StringHashMapUnmanaged(*Node) = .empty,
};

pub const Resolved = struct { route: *const Route, rest: []const []const u8 };
pub const Selection = enum { any, command };

pub const Tree = struct {
    arena: std.heap.ArenaAllocator,
    root: *const Node,
    routes: []const Route,
    normalizer: Normalizer,

    pub fn init(allocator: Allocator, normalizer: Normalizer, input: []const Route) FsError!Tree {
        if (input.len > max_routes) return error.ResourceLimit;
        var total: usize = 0;
        for (input) |route| {
            if (route.segments.len > max_total_segments - total) return error.ResourceLimit;
            total += route.segments.len;
        }
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const routes = try owned.alloc(Route, input.len);
        for (input, routes) |route, *copy| copy.* = try route.copy(owned, normalizer);
        std.mem.sortUnstable(Route, routes, {}, routeLessThan);
        const root = try owned.create(Node);
        root.* = .{};
        for (routes) |*route| {
            var node = root;
            for (route.segments) |segment| {
                const slot = try node.children.getOrPut(owned, segment);
                if (!slot.found_existing) {
                    const child = try owned.create(Node);
                    child.* = .{};
                    slot.value_ptr.* = child;
                }
                node = slot.value_ptr.*;
            }
            if (node.route != null) return error.DuplicateRoute;
            node.route = route;
        }
        return .{ .arena = arena, .root = root, .routes = routes, .normalizer = normalizer };
    }

    pub fn deinit(tree: *Tree) void {
        tree.arena.deinit();
        tree.* = undefined;
    }

    /// The matched route borrows the tree. The remaining argv borrows the input.
    pub fn resolve(tree: *const Tree, allocator: Allocator, input: []const []const u8, selection: Selection) FsError!Resolved {
        try arguments.validateTokens(input);
        var node = tree.root;
        var matched: ?Resolved = null;
        for (input, 0..) |segment, i| {
            const length = arguments.utf16Length(segment) orelse return error.ParseFailed;
            if (length == 0 or length > max_route_name_length) {
                if (matched != null) break;
                return error.ResourceLimit;
            }
            const canonical = try normalize(tree.normalizer, allocator, segment);
            defer allocator.free(canonical);
            if (!std.unicode.utf8ValidateSlice(canonical)) return error.InvalidRoute;
            node = node.children.get(canonical) orelse break;
            if (node.route) |route| {
                if (selection == .any or route.isCommandRoute()) matched = .{ .route = route, .rest = input[i + 1 ..] };
            }
        }
        return matched orelse error.UnknownCommand;
    }

    pub fn resolveExact(tree: *const Tree, allocator: Allocator, input: []const []const u8, selection: Selection) FsError!*const Route {
        const match = try tree.resolve(allocator, input, selection);
        if (match.rest.len != 0) return error.UnknownCommand;
        return match.route;
    }
};

fn routeLessThan(_: void, left: Route, right: Route) bool {
    const shared = @min(left.segments.len, right.segments.len);
    for (left.segments[0..shared], right.segments[0..shared]) |lhs, rhs| {
        const order = resource.utf16Order(lhs, rhs);
        if (order != .eq) return order == .lt;
    }
    return left.segments.len < right.segments.len;
}

fn copySchema(owned: Allocator, ref: SchemaRef) FsError!SchemaRef {
    return switch (ref) {
        .MarkdownArgs, .MarkdownOutput, .None => ref,
        .Module => |input| .{ .Module = .{ .path = try copyText(owned, input.path), .field = input.field } },
        .Inline => |input| .{ .Inline = snapshotJson(owned, input) catch |err| switch (err) {
            error.DecodeFailed => return error.InvalidRoute,
            else => return err,
        } },
    };
}

/// The supplied allocator must be an arena with the desired result lifetime.
pub fn snapshotJson(owned: Allocator, json: Json) FsError!Json {
    var result = try bounded_json.admitStrict(owned, json, .{
        .max_bytes = 16 * 1024 * 1024,
        .max_depth = 64,
        .max_members = 4096,
        .max_nodes = 16384,
        .max_string_bytes = 16 * 1024,
        .max_key_bytes = 1024,
    }, .{});
    if (result != .ok) {
        result.deinit();
        return error.DecodeFailed;
    }
    return result.ok.value;
}

fn normalize(normalizer: Normalizer, allocator: Allocator, text: []const u8) FsError![]u8 {
    return normalizer.normalize(normalizer.context, allocator, text) catch |err| switch (err) {
        error.InvalidText => error.InvalidRoute,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn copyText(allocator: Allocator, text: []const u8) FsError![]u8 {
    if (!validText(text, max_path_length)) return error.InvalidRoute;
    return allocator.dupe(u8, text);
}

fn copyPaths(allocator: Allocator, texts: []const []const u8) FsError![]const []const u8 {
    if (texts.len > max_capabilities) return error.InvalidRoute;
    const copies = try allocator.alloc([]const u8, texts.len);
    for (texts, copies) |text, *copy| copy.* = try copyText(allocator, text);
    return copies;
}

fn validText(text: []const u8, maximum: usize) bool {
    const length = arguments.utf16Length(text) orelse return false;
    return length > 0 and length <= maximum and std.mem.findScalar(u8, text, 0) == null;
}

fn validSegment(text: []const u8) bool {
    return validText(text, max_segment_length) and !std.mem.eql(u8, text, ".") and
        !std.mem.eql(u8, text, "..") and std.mem.findScalar(u8, text, '/') == null;
}

fn isAbsolutePath(text: []const u8) bool {
    return std.mem.startsWith(u8, text, "/") or std.mem.startsWith(u8, text, "file:///") or
        (text.len >= 3 and std.ascii.isAlphabetic(text[0]) and text[1] == ':' and (text[2] == '\\' or text[2] == '/'));
}

test "route identity uses NFC while the longest-prefix argument tail stays exact" {
    const allocator = std.testing.allocator;
    const root: Route = .{
        .name = "café",
        .segments = &.{"café"},
        .kind = .module,
        .source_path = "/flows/main",
        .input = .None,
        .output = .None,
        .effects = .{ .mode = .hermetic, .onConflict = .fail, .tier = .sealed },
        .model_invocable = true,
    };
    var child = root;
    child.name = "cafe\u{0301}/review";
    child.segments = &.{ "cafe\u{0301}", "review" };
    var hidden = child;
    hidden.name = "café/review/internal";
    hidden.segments = &.{ "café", "review", "internal" };
    hidden.model_invocable = false;
    var tree = try Tree.init(allocator, .native, &.{ hidden, child, root });
    defer tree.deinit();
    try std.testing.expectEqualStrings("café", tree.routes[0].name);
    const match = try tree.resolve(allocator, &.{ "cafe\u{0301}", "review", "internal", "e\u{0301}" }, .command);
    try std.testing.expectEqualStrings("café/review", match.route.name);
    try std.testing.expectEqualDeep(&[_][]const u8{ "internal", "e\u{0301}" }, match.rest);
    try std.testing.expectError(error.UnknownCommand, tree.resolveExact(allocator, hidden.segments, .command));
    var alias = root;
    alias.name = "cafe\u{0301}";
    alias.segments = &.{"cafe\u{0301}"};
    try std.testing.expectError(error.DuplicateRoute, Tree.init(allocator, .native, &.{ root, alias }));
}
