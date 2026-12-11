//! Organize inventory into source-owned migration units before any workspace edit.
const std = @import("std");
const model = @import("model.zig");
const commands = @import("commands.zig");
const decisions = @import("decisions.zig");
const Graph = @import("graph.zig").Graph;

const Allocator = model.Allocator;
const Error = model.Error;
const Text = []const u8;
const TextSet = std.StringHashMapUnmanaged(void);
const TextList = std.ArrayList(Text);
const SitesByFile = std.StringHashMapUnmanaged(std.ArrayList(model.Occurrence));

pub const UnitKind = enum { dependencies, workflow, integration, project };

pub const Unit = struct {
    id: Text,
    kind: UnitKind,
    sources: []const Text,
    targets: []const Text,
    constructs: []const model.Occurrence,
    unsafe: []const Text,
    notes: []const model.Note,
};

pub const Options = struct {
    flows_dir: Text = commands.default_flows_dir,
    commands: commands.Overrides = .{},
    units: ?[]const Text = null,
};

pub const Issue = union(enum) {
    /// Flow name borrowed from the first source, excluding the workflow prefix.
    duplicate_workflow: Text,
    /// Unit ID borrowed from Options.units.
    unknown_unit: Text,
};

pub const Plan = struct {
    arena: *std.heap.ArenaAllocator,
    units: []const Unit,
    inventory: []const model.Occurrence,
    mapping: []const decisions.Decision,
    specifiers: model.SpecifierContext,
    verification: commands.Verification,

    pub fn deinit(plan: *Plan) void {
        model.release(plan.arena);
        plan.* = undefined;
    }
};

pub fn build(allocator: Allocator, project: model.Project, options: Options, issue: ?*?Issue) Error!Plan {
    if (issue) |detail| detail.* = null;
    const arena = try model.own(allocator);
    errdefer model.release(arena);
    const output = arena.allocator();
    var work = std.heap.ArenaAllocator.init(allocator);
    defer work.deinit();
    const scratch = work.allocator();

    try validateProject(project);
    const verification = try commands.derive(output, project, options.commands, options.flows_dir);
    const specifiers = try specifierContext(output, project.manifests);
    const inventory = try output.alloc(model.Occurrence, project.inventory.len);
    var sites: SitesByFile = .empty;
    const mapping = try decisions.merge(output, project.inventory);
    for (inventory, project.inventory) |*site, entry| {
        site.* = try decisions.clone(output, entry);
        const found = try sites.getOrPut(scratch, site.file);
        if (!found.found_existing) found.value_ptr.* = .empty;
        try found.value_ptr.append(scratch, site.*);
    }

    const workflow_paths = try uniqueLegacy(scratch, project.workflows, issue);
    const graph = try Graph.build(scratch, project.imports);
    const ordered = try graph.order(scratch, workflow_paths);
    var units: std.ArrayList(Unit) = .empty;
    try units.append(output, try dependencies(output, project.manifests, verification.notes));

    var claimed: TextSet = .empty;
    const shared = try makeSet(scratch, &.{ project.components, project.libraries });
    const prompts = try makeSet(scratch, &.{project.prompts});
    const assemblies: Assemble = .{ .output = output, .sites = sites, .flows_dir = verification.flows_dir };
    for (ordered.paths) |path| {
        var walk = std.heap.ArenaAllocator.init(allocator);
        defer walk.deinit();
        const dependencies_found = try graph.reachable(walk.allocator(), path, 8);
        const attached = try claim(output, dependencies_found, shared, &claimed);
        const prompt_files = try claim(output, dependencies_found, prompts, &claimed);
        const parts = try std.mem.concat(output, Text, &.{ &.{path}, attached, prompt_files });
        const sources = try clonePaths(output, parts);
        const name = flowName(path);
        const targets = try output.dupe(Text, &.{try std.fmt.allocPrint(output, "{s}/{s}/flow.ts", .{
            verification.flows_dir, name,
        })});
        const notes = try cycleNotes(output, ordered.cycles, path);
        const id = try std.fmt.allocPrint(output, "workflow:{s}", .{name});
        try units.append(output, try assemblies.unit(id, .workflow, sources, targets, notes));
    }

    try appendIntegrationUnits(scratch, assemblies, project.integrations, &units);
    try units.append(output, try projectUnit(scratch, assemblies, project));
    const selected = try filter(output, try units.toOwnedSlice(output), options.units, issue);
    return .{
        .arena = arena,
        .units = selected,
        .inventory = inventory,
        .mapping = mapping,
        .specifiers = specifiers,
        .verification = verification,
    };
}

fn validateProject(project: model.Project) Error!void {
    for ([_][]const Text{
        project.files,   project.tsconfigs, project.components, project.libraries, project.prompts, project.config_files,
        project.scripts,
    }) |paths| {
        for (paths) |path| try model.validatePath(path);
    }
    for (project.manifests) |manifest| try model.validatePath(manifest.path);
    if (project.config_path) |path| try model.validatePath(path);
    if (project.configured_test) |test_line| try model.validateText(test_line);
}

pub fn flowName(path: Text) Text {
    const prefix = ".smithers/workflows/";
    var relative = path;
    var seek: usize = 0;
    while (std.mem.findPos(u8, path, seek, prefix)) |start| {
        seek = start + prefix.len;
        if ((start == 0 or path[start - 1] == '/') and seek < path.len) {
            relative = path[seek..];
            break;
        }
    }
    if (std.mem.findScalarLast(u8, relative, '.')) |dot| {
        if (dot + 1 < relative.len and std.mem.findScalar(u8, relative[dot + 1 ..], '/') == null) {
            return relative[0..dot];
        }
    }
    return relative;
}

fn uniqueLegacy(arena: Allocator, workflows: []const model.Workflow, issue: ?*?Issue) Error![]const Text {
    var names: TextSet = .empty;
    var paths: TextList = .empty;
    for (workflows) |workflow| {
        try model.validatePath(workflow.path);
        if (workflow.api == .flows) continue;
        const name = flowName(workflow.path);
        try model.validatePath(name);
        const entry = try names.getOrPut(arena, name);
        if (entry.found_existing) {
            if (issue) |detail| detail.* = .{ .duplicate_workflow = entry.key_ptr.* };
            return error.UnsupportedProject;
        }
        try paths.append(arena, workflow.path);
    }
    return paths.toOwnedSlice(arena);
}

fn specifierContext(arena: Allocator, manifests: []const model.Manifest) Error!model.SpecifierContext {
    var local = false;
    var scoped: TextSet = .empty;
    for (manifests) |manifest| {
        for (manifest.old_packages) |pkg| {
            try model.validateText(pkg.name);
            if (model.equal(pkg.name, "smithers")) local = true;
            if (std.mem.startsWith(u8, pkg.name, "@smthrs/")) {
                try scoped.put(arena, pkg.name["@smthrs/".len..], {});
            }
        }
    }
    return .{ .local_facade = local, .old_scoped = try copySortedSet(arena, scoped) };
}

fn dependencies(arena: Allocator, manifests: []const model.Manifest, notes: []const model.Note) Error!Unit {
    var files: TextList = .empty;
    for (manifests) |manifest| {
        if (manifest.old_packages.len > 0) try files.append(arena, try arena.dupe(u8, manifest.path));
    }
    std.mem.sort(Text, files.items, {}, model.less);
    const owned = try files.toOwnedSlice(arena);
    return .{
        .id = "dependencies",
        .kind = .dependencies,
        .sources = owned,
        .targets = owned,
        .constructs = &.{},
        .unsafe = &.{},
        .notes = notes,
    };
}

const Assemble = struct {
    output: Allocator,
    sites: SitesByFile,
    flows_dir: Text,

    fn unit(
        self: Assemble,
        id: Text,
        kind: UnitKind,
        sources: []const Text,
        targets: []const Text,
        notes: []const model.Note,
    ) Error!Unit {
        var constructs: std.ArrayList(model.Occurrence) = .empty;
        var unsafe: TextSet = .empty;
        for (sources) |source| {
            const entries = self.sites.get(source) orelse continue;
            try constructs.appendSlice(self.output, entries.items);
            for (entries.items) |entry| {
                const mapping = entry.mapping orelse continue;
                if (mapping.class == .unsafe) try unsafe.put(self.output, entry.construct, {});
            }
        }
        return .{
            .id = id,
            .kind = kind,
            .sources = sources,
            .targets = targets,
            .constructs = try constructs.toOwnedSlice(self.output),
            .unsafe = try copySortedSet(self.output, unsafe),
            .notes = notes,
        };
    }
};

fn makeSet(arena: Allocator, lists: []const []const Text) Error!TextSet {
    var set: TextSet = .empty;
    for (lists) |list| {
        for (list) |name| try set.put(arena, name, {});
    }
    return set;
}

fn claim(arena: Allocator, reachable: TextSet, relevant: TextSet, claimed: *TextSet) Error![]const Text {
    var list: TextList = .empty;
    var keys = reachable.keyIterator();
    while (keys.next()) |key| {
        if (!relevant.contains(key.*)) continue;
        const entry = try claimed.getOrPut(arena, key.*);
        if (!entry.found_existing) try list.append(arena, key.*);
    }
    std.mem.sort(Text, list.items, {}, model.less);
    return list.toOwnedSlice(arena);
}

fn cycleNotes(arena: Allocator, cycles: []const []const Text, path: Text) Error![]const model.Note {
    var notes: std.ArrayList(model.Note) = .empty;
    for (cycles) |cycle| {
        if (!includes(cycle, path)) continue;
        const chain = try std.mem.join(arena, " -> ", cycle);
        try notes.append(arena, .{
            .construct = "workflow import cycle",
            .reason = try std.fmt.allocPrint(arena, "{s} import each other, so no dependency order exists", .{chain}),
            .file = try arena.dupe(u8, path),
            .line = 1,
            .suggestion = "migrate these workflows together, or break the cycle before running apply",
        });
    }
    return notes.toOwnedSlice(arena);
}

fn appendIntegrationUnits(
    scratch: Allocator,
    assemblies: Assemble,
    integrations: []const model.Integration,
    units: *std.ArrayList(Unit),
) Error!void {
    var groups: std.StringHashMapUnmanaged(TextSet) = .empty;
    for (integrations) |integration| {
        try model.validateText(integration.name);
        if (integration.name.len == 0) return error.InvalidLayout;
        try model.validatePath(integration.file);
        const found = try groups.getOrPut(scratch, integration.name);
        if (!found.found_existing) found.value_ptr.* = .empty;
        try found.value_ptr.put(scratch, integration.file, {});
    }
    const sorted = try scratch.alloc(Text, groups.count());
    var keys = groups.keyIterator();
    for (sorted) |*key| key.* = keys.next().?.*;
    std.mem.sort(Text, sorted, {}, model.less);
    const arena = assemblies.output;
    for (sorted) |name| {
        const sources = try copySortedSet(arena, groups.get(name).?);
        const id = try std.fmt.allocPrint(arena, "integration:{s}", .{name});
        try units.append(arena, try assemblies.unit(id, .integration, sources, &.{}, &.{}));
    }
}

fn projectUnit(scratch: Allocator, assemblies: Assemble, project: model.Project) Error!Unit {
    const arena = assemblies.output;
    var paths = try makeSet(scratch, &.{ project.tsconfigs, project.config_files, project.scripts });
    for (project.manifests) |manifest| try paths.put(scratch, manifest.path, {});
    if (project.config_path) |path| try paths.put(scratch, path, {});
    const has_ignore = includes(project.files, ".gitignore") or paths.contains(".gitignore");
    if (has_ignore) try paths.put(scratch, ".gitignore", {});
    const seat = try std.fmt.allocPrint(arena, "{s}/seats.ts", .{assemblies.flows_dir});
    const targets = if (has_ignore) try arena.dupe(Text, &.{seat}) else try arena.dupe(Text, &.{ ".gitignore", seat });
    return .{
        .id = "project",
        .kind = .project,
        .sources = try copySortedSet(arena, paths),
        .targets = targets,
        .constructs = &.{},
        .unsafe = &.{},
        .notes = &.{},
    };
}

fn clonePaths(arena: Allocator, paths: []const Text) Error![]const Text {
    const owned = try arena.alloc(Text, paths.len);
    for (owned, paths) |*copy, path| copy.* = try arena.dupe(u8, path);
    return owned;
}

fn copySortedSet(arena: Allocator, paths: TextSet) Error![]const Text {
    const sorted = try arena.alloc(Text, paths.count());
    var it = paths.keyIterator();
    for (sorted) |*entry| entry.* = try arena.dupe(u8, it.next().?.*);
    std.mem.sort(Text, sorted, {}, model.less);
    return sorted;
}

fn includes(list: []const Text, text: Text) bool {
    for (list) |item| if (model.equal(item, text)) return true;
    return false;
}

fn filter(arena: Allocator, units: []const Unit, selector: ?[]const Text, issue: ?*?Issue) Error![]const Unit {
    const requested = selector orelse return units;
    var unknown: ?Text = null;
    var known: TextSet = .empty;
    for (units) |unit| try known.put(arena, unit.id, {});
    const selected = try makeSet(arena, &.{requested});
    for (requested) |id| {
        try model.validateText(id);
        if (known.contains(id)) continue;
        if (unknown == null or model.less({}, id, unknown.?)) unknown = id;
    }
    if (unknown) |id| {
        if (issue) |detail| detail.* = .{ .unknown_unit = id };
        return error.UnsupportedProject;
    }
    var retained: std.ArrayList(Unit) = .empty;
    for (units) |unit| {
        if (selected.contains(unit.id)) try retained.append(arena, unit);
    }
    return retained.toOwnedSlice(arena);
}
