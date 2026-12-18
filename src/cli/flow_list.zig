//! Local flow catalog commands share the Control registry projection.
const std = @import("std");
const smithers = @import("smithers");
const flow_discovery = @import("flow_discovery.zig");
const flow_presentation = @import("flow_presentation.zig");
const project_root = @import("project_root.zig");
const operator = @import("operator_output.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Row = flow_presentation.Row;
const App = flow_presentation.App;
const Presentation = flow_presentation.Presentation;
const Warning = smithers.registry.Warning;
const max_entries = 50_000;
const max_bytes = 16 * 1024 * 1024;
const json_options: std.json.Stringify.Options = .{ .emit_null_optional_fields = false };
const help = "Usage: smithers-zig ls [--root <directory>] [--json]\n";

const Command = struct { offset: usize, json: bool };

pub fn match(args: []const []const u8) ?Command {
    const json = args.len != 0 and std.mem.eql(u8, args[0], "--json");
    const start: usize = @intFromBool(json);
    const command = args[start..];
    if (command.len == 0) return null;
    if (std.mem.eql(u8, command[0], "ls")) return .{ .offset = start + 1, .json = json };
    if (command.len >= 2 and std.mem.eql(u8, command[1], "list") and
        (std.mem.eql(u8, command[0], "flow") or std.mem.eql(u8, command[0], "workflow")))
        return .{ .offset = start + 2, .json = json };
    return null;
}

const Arguments = struct {
    root: ?[]const u8 = null,
    json: bool,

    fn parse(args: []const []const u8, json: bool) error{InvalidArguments}!Arguments {
        var result: Arguments = .{ .json = json };
        var index: usize = 0;
        while (index < args.len) : (index += 1) {
            const argument = args[index];
            if (std.mem.eql(u8, argument, "--json") and !result.json) {
                result.json = true;
                continue;
            }
            if (!std.mem.eql(u8, argument, "--root") or result.root != null) return error.InvalidArguments;
            index += 1;
            if (index == args.len) return error.InvalidArguments;
            const root = args[index];
            if (root.len == 0 or std.mem.startsWith(u8, root, "--") or std.mem.indexOfScalar(u8, root, 0) != null)
                return error.InvalidArguments;
            result.root = root;
        }
        return result;
    }
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8, json: bool) !u8 {
    if (args.len == 1 and std.mem.eql(u8, args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    const options = Arguments.parse(args, json) catch {
        try output.writeAll(help);
        return 2;
    };
    const remote: []const u8 = init.environ_map.get("SMITHERS_REMOTE") orelse "";
    if (remote.len != 0) return error.RemoteFlowListingUnavailable;
    var scratch: std.heap.ArenaAllocator = .init(init.gpa);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const selected = try project_root.find(arena, init.io, options.root);
    const root = try Io.Dir.cwd().realPathFileAlloc(init.io, selected, arena);
    const directory = try Io.Dir.openDirAbsolute(init.io, root, .{ .follow_symlinks = false });
    defer directory.close(init.io);
    const presentation = try Presentation.read(init.gpa, arena, init.io, directory, .native);
    if (!try project_root.exists(directory, init.io, flow_discovery.project_directory)) {
        try render(output, options.json, &.{}, &.{}, null, presentation.apps);
        return 0;
    }
    const path = try std.fs.path.join(arena, &.{ root, flow_discovery.project_directory });
    var discovery: flow_discovery.FlowDiscovery = undefined;
    try discovery.init(init.gpa, init.io, path);
    defer discovery.deinit();
    var view = try discovery.registry.view();
    defer view.deinit();
    try renderView(arena, init.io, output, view, presentation, options.json);
    return 0;
}

fn renderView(arena: Allocator, io: Io, output: *Io.Writer, view: smithers.registry.View, presentation: Presentation, json: bool) !void {
    const warnings = view.warnings();
    if (warnings.len > max_entries) return error.FlowListingResourceLimit;
    var rows: std.ArrayList(Row) = .empty;
    var buffer: [1024]u8 = undefined;
    var size: Io.Writer.Discarding = .init(&buffer);
    for (warnings) |warning| try charge(&size, warning);
    for (view.entries()) |entry| {
        try io.checkCancel();
        if (flow_discovery.isReserved(entry.name)) continue;
        if (rows.items.len == max_entries - warnings.len) return error.FlowListingResourceLimit;
        const row = try smithers.control.flow_list.projectRow(arena, entry);
        try charge(&size, row);
        try rows.append(arena, .{ .flowId = row.flowId, .description = row.description, .inputSchema = row.inputSchema });
    }
    const presented = try presentation.present(arena, rows.items, max_entries - warnings.len);
    try render(output, json, rows.items, warnings, presented, presentation.apps);
}

fn charge(size: *Io.Writer.Discarding, value: anytype) !void {
    try std.json.Stringify.value(value, json_options, &size.writer);
    try size.writer.writeByte('\n');
    if (size.fullCount() > max_bytes) return error.FlowListingResourceLimit;
}

const Page = struct {
    _tag: []const u8 = "flows",
    items: []const Row,
    warnings: ?[]const Warning,
    apps: ?[]const App = null,

    fn fits(page: Page) Io.Writer.Error!bool {
        const warnings = if (page.warnings) |some| some.len else 0;
        const apps = if (page.apps) |some| some.len else 0;
        if (page.items.len + warnings + apps > max_entries) return false;
        var buffer: [1024]u8 = undefined;
        var size: Io.Writer.Discarding = .init(&buffer);
        try std.json.Stringify.value(page, json_options, &size.writer);
        return size.fullCount() < max_bytes;
    }
};

fn render(output: *Io.Writer, json: bool, discovered: []const Row, warnings: []const Warning, featured: ?[]const Row, home_apps: []const App) !void {
    var page: Page = .{ .items = discovered, .warnings = if (warnings.len == 0) null else warnings };
    if (!(try page.fits())) return error.FlowListingResourceLimit;
    if (featured) |items| {
        const candidate: Page = .{ .items = items, .warnings = page.warnings };
        if (try candidate.fits()) page = candidate;
    }
    if (home_apps.len != 0) {
        const candidate: Page = .{ .items = page.items, .warnings = page.warnings, .apps = home_apps };
        if (try candidate.fits()) page = candidate;
    }
    if (json) {
        try std.json.Stringify.value(page, json_options, output);
        return output.writeByte('\n');
    }
    const rows = page.items;
    const apps = page.apps orelse &.{};
    if (rows.len == 0) try output.writeAll("No flows discovered under " ++ flow_discovery.project_directory ++ "/.\n");
    var width: usize = 0;
    for (rows) |row| width = @max(width, operator.width(row.flowId));
    for (rows) |row| {
        const length = operator.width(row.flowId);
        try output.writeAll(if (row.featured == true) "* " else "  ");
        try operator.oneLine(output, row.flowId);
        try output.splatByteAll(' ', width - length + 2);
        try operator.oneLine(output, row.summary orelse row.description);
        try output.writeByte('\n');
    }
    for (warnings) |warning| {
        if (warning.code != .retired_root) continue;
        try operator.oneLine(output, warning.message);
        try output.writeByte('\n');
    }
    if (apps.len == 0) return;
    try output.writeAll("apps:\n");
    width = 0;
    for (apps) |app| width = @max(width, operator.width(app.title));
    for (apps) |app| {
        const length = operator.width(app.title);
        try output.writeAll("  ");
        try operator.oneLine(output, app.title);
        try output.splatByteAll(' ', width - length + 2);
        try operator.oneLine(output, app.flow);
        try output.writeByte('\n');
    }
}
