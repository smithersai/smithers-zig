//! Projects Markdown and SKILL.md metadata without evaluating the prompt body.
const std = @import("std");
const registry = @import("../registry.zig");
const bounded = @import("../bounded_json.zig");
const skill = @import("../core/skill.zig");
const budget_types = @import("../core/limits.zig");
const placement = @import("../core/placement.zig");
const discovery = @import("discovery.zig");
const authority = @import("authority.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = registry.DiscoveryError;
const field = registry.descriptor.field;
const trim = skill.trimWhitespace;
const eq = std.mem.eql;

pub const Projector = struct {
    frontmatter: skill.FrontmatterParser,
    module: ?discovery.Projector = null,

    pub fn service(projector: *Projector) discovery.Projector {
        return .{ .context = projector, .project = project };
    }

    fn project(context: ?*anyopaque, allocator: Allocator, io: Io, entry: discovery.Entry) Error!discovery.Projection {
        const projector: *const Projector = @ptrCast(@alignCast(context orelse return error.Unknown));
        if (!eq(u8, entry.filename, "flow.mdx") and !eq(u8, entry.filename, "SKILL.md")) {
            if (projector.module) |module| return module.project(module.context, allocator, io, entry);
            const warning = try allocator.alloc(registry.Warning, 1);
            warning[0] = .{ .code = .unsupported_module_metadata, .path = entry.path, .message = "Module metadata requires a configured projector" };
            return .{ .warnings = warning };
        }
        var state: Projection = .{ .arena = allocator, .entry = entry };
        const parsed = try state.parse(io, projector.frontmatter);
        return state.finish(parsed);
    }
};

/// A dependency-free frontmatter adapter for JSON mappings inside a fence.
/// A YAML adapter can supply the same parser contract for existing sources.
pub const json_frontmatter: skill.FrontmatterParser = .{ .context = null, .parse = parseJson };

pub const yaml_frontmatter: skill.FrontmatterParser = @import("yaml_frontmatter.zig").parser;
/// Discovery also accepts native JSON mapping documents with typed scalars.
pub const local_frontmatter: skill.FrontmatterParser = .{ .context = null, .parse = parseLocal };

fn parseLocal(_: ?*anyopaque, allocator: Allocator, io: Io, source: []const u8) skill.ParserError!Json {
    try io.checkCancel();
    if (std.mem.startsWith(u8, trim(source), "{")) {
        if (parseJson(null, allocator, io, source)) |value| {
            return value;
        } else |err| {
            if (err != error.InvalidFrontmatter) return err;
        }
    }
    return yaml_frontmatter.parse(yaml_frontmatter.context, allocator, io, source);
}

fn parseJson(_: ?*anyopaque, allocator: Allocator, _: Io, source: []const u8) skill.ParserError!Json {
    json.preflight(allocator, source, .{ .max_frame = 64 * 1024, .max_depth = 32, .max_tokens = 4096 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidFrontmatter,
    };
    return std.json.parseFromSliceLeaky(Json, allocator, source, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidFrontmatter,
    };
}

/// Renders the fixed `MarkdownArgs` boundary and strips only leading frontmatter.
pub fn render(allocator: Allocator, text: []const u8, base_directory: []const u8, args: []const u8) (Allocator.Error || error{InvalidPrompt})![]u8 {
    if (!std.unicode.utf8ValidateSlice(text) or !std.unicode.utf8ValidateSlice(base_directory) or !std.unicode.utf8ValidateSlice(args) or
        std.mem.findScalar(u8, text, 0) != null or std.mem.findScalar(u8, args, 0) != null or
        std.mem.findAny(u8, base_directory, "\x00\r\n") != null) return error.InvalidPrompt;
    const body = skill.splitFrontmatter(text).body;
    return std.mem.concat(allocator, u8, &.{
        body,
        "\n\nSupporting skill resources are available relative to this skill directory but are not loaded into context unless needed:\n<skill_resources>\n- Base directory: ",
        base_directory,
        "\n- Resolve relative resource paths from this directory and read only the files you need.\n</skill_resources>",
        if (args.len == 0) "" else "\n\n",
        args,
    });
}

const Projection = struct {
    arena: Allocator,
    entry: discovery.Entry,
    warnings: std.ArrayList(registry.Warning) = .empty,

    fn parse(state: *Projection, io: Io, parser: skill.FrontmatterParser) Error!?Json {
        const split = skill.splitFrontmatter(state.entry.metadata);
        const source = split.frontmatter orelse return .{ .object = .empty };
        if (trim(source).len == 0) return .{ .object = .empty };
        const value = parser.parse(parser.context, state.arena, io, source) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.InvalidFrontmatter => {
                try state.warn(.frontmatter_parse_error, null, "Could not parse frontmatter");
                return null;
            },
        };
        if (value != .object) {
            try state.warn(.frontmatter_parse_error, null, "Frontmatter must be a YAML object");
            return null;
        }
        var admitted = try bounded.admitStrict(state.arena, value, .{
            .max_bytes = 128 * 1024,
            .max_depth = 32,
            .max_members = 4096,
            .max_nodes = 8192,
            .max_string_bytes = 64 * 1024,
            .max_key_bytes = 4096,
        }, .{});
        defer admitted.deinit();
        if (admitted != .ok) {
            try state.warn(.non_serializable_frontmatter, null, "Frontmatter exceeds its limits or contains non-serializable values");
            return null;
        }
        return value;
    }

    fn finish(state: *Projection, parsed: ?Json) Error!discovery.Projection {
        const fields = parsed orelse return state.refused();
        const entry = state.entry;
        const basename = std.fs.path.basenamePosix(entry.directory);
        if (entry.source.skills_only) {
            const checked = try skill.validateSkillFrontmatter(state.arena, fields.object);
            if (checked == .refused or !eq(u8, checked.ok.name, basename)) {
                const message = if (checked == .refused) try std.fmt.allocPrint(state.arena, "SKILL.md frontmatter is invalid ({s})", .{@tagName(checked.refused.code)}) else "SKILL.md name must equal its directory name";
                try state.warn(.frontmatter_parse_error, null, message);
                return state.refused();
            }
        }
        const name = try state.deriveName(fields, basename);
        const description = asString(field(fields, "description") orelse .null) orelse "";
        if (trim(description).len == 0) {
            try state.warn(.missing_description, name, "Markdown flows require a non-empty frontmatter description");
            return state.refused();
        }
        const shown = shorten(description, 1024);
        if (shown.len != description.len) try state.warn(.invalid_description, name, "Frontmatter description was truncated to 1024 characters");
        try state.standard(fields);
        const flows = try state.deriveFlows(fields);
        const capabilities = (try state.deriveCapabilities(fields, flows.len != 0)) orelse return state.refused();
        const visible = try state.modelInvocable(fields);
        const effect = try state.deriveEffects(field(fields, "effects"), capabilities);
        var selected_placement: ?placement.Name = null;
        if (field(fields, "placement")) |value| {
            selected_placement = asEnum(placement.Name, value);
            if (selected_placement == null) try state.warn(.invalid_placement, null, "Ignoring an invalid placement declaration");
        }
        var sandbox: ?budget_types.SandboxSelection = null;
        if (field(fields, "sandbox")) |configured| {
            sandbox = try state.deriveSandbox(configured, field(fields, "placement"));
            if (sandbox == null) {
                try state.warn(.invalid_sandbox, null, "Invalid sandbox provider, placement, network or limits; flow refused");
                return state.refused();
            }
            selected_placement = .sandbox;
        }
        var budget: ?JsBudget = null;
        if (field(fields, "budget")) |value| {
            budget = decodeBudget(value);
            if (budget == null) {
                try state.warn(.invalid_budget, null, "Frontmatter budget must declare valid ceilings and an allowed policy; flow refused");
                return state.refused();
            }
        }
        if (field(fields, "deadline")) |value| {
            const deadline = decodeDeadline(value) orelse {
                try state.warn(.invalid_deadline, null, "Frontmatter deadline must be a positive duration or whole milliseconds; flow refused");
                return state.refused();
            };
            if (budget == null) budget = .{};
            budget.?.deadline = deadline;
        }
        var model: ?Json = null;
        if (field(fields, "model")) |value| {
            if (validModel(value)) {
                model = value;
            } else {
                try state.warn(.invalid_model, name, "Expected a non-empty seat name or a list of seat names");
                if (value == .array) return state.refused();
            }
        }

        try state.knownFields(fields);
        const wire = try encode(state.arena, .{
            .name = name,
            .description = shown,
            .path = entry.path,
            .body = .{ ._tag = "Markdown", .path = entry.path, .baseDirectory = entry.directory, .contentDigest = &entry.content_digest },
            .input = .{ ._tag = "MarkdownArgs" },
            .output = .{ ._tag = "MarkdownOutput" },
            .effects = effect,
            .frontmatter = fields,
            .model = Option(Json).init(model),
            .placement = Option(placement.Name).init(selected_placement),
            .capabilities = capabilities,
            .flows = flows,
            .modelInvocable = visible,
            .provenance = .{ .root = entry.root, .source = entry.source.name },
            .sandbox = sandbox,
            .budget = budget,
        });
        return .{ .descriptor = wire, .warnings = state.warnings.items };
    }

    fn refused(state: Projection) discovery.Projection {
        return .{ .warnings = state.warnings.items };
    }

    fn warn(state: *Projection, code: registry.WarningCode, name: ?[]const u8, message: []const u8) Allocator.Error!void {
        try state.warnings.append(state.arena, .{ .code = code, .path = state.entry.path, .name = name, .message = message });
    }

    fn deriveName(state: *Projection, fields: Json, basename: []const u8) Allocator.Error![]const u8 {
        const raw = field(fields, "name");
        if (state.entry.source.naming == .path) {
            if (raw != null) try state.warn(.name_field_ignored, null, "Ignoring frontmatter name because this source uses path-derived names");
            return state.entry.path_name orelse basename;
        }
        const value = raw orelse {
            try state.warn(.missing_name, basename, "Frontmatter name is missing; using the directory name instead");
            return basename;
        };
        const chosen = trim(asString(value) orelse "");
        if (!skill.isSkillName(chosen)) {
            try state.warn(.invalid_name, basename, "Invalid frontmatter name; using the directory name instead");
            return basename;
        }
        if (!eq(u8, chosen, basename)) try state.warn(.directory_name_mismatch, chosen, "Frontmatter name does not match the skill directory");
        return chosen;
    }

    fn deriveFlows(state: *Projection, fields: Json) Allocator.Error![]const []const u8 {
        const provided = field(fields, "flows") orelse .null;
        const raw = if (provided != .null) provided else field(fields, "allowed-tools") orelse return &.{};
        if (raw == .string) return skill.splitWords(state.arena, raw.string);
        if (try strings(state.arena, raw)) |values| return values;
        try state.warn(.invalid_allowed_tools, null, "Ignoring malformed flows; expected a string array or Agent Skills allowed-tools string");
        return &.{};
    }

    fn deriveCapabilities(state: *Projection, fields: Json, delegate: bool) Allocator.Error!?[]const []const u8 {
        const raw = field(fields, "capabilities") orelse {
            if (state.entry.source.undeclared_capabilities == .none) {
                try state.warn(.unprojectable_authority, null, "Markdown authority is not declared; the flow receives no capability");
                return &.{};
            }
            try state.warn(.unprojectable_authority, null, if (delegate) "Delegated flow authority cannot be projected statically; the flow receives every capability" else "Markdown authority is not declared; the flow receives every capability");
            return &.{"*"};
        };
        const values = if (raw == .string) blk: {
            try state.warn(.invalid_capabilities, null, "Frontmatter capabilities should be a string array; accepting the space-separated string");
            break :blk try skill.splitWords(state.arena, raw.string);
        } else (try strings(state.arena, raw)) orelse {
            try state.warn(.invalid_capabilities, null, "Frontmatter capabilities must be a string array; the flow is not discovered");
            return null;
        };
        if (!delegate) return values;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var deduped: std.ArrayList([]const u8) = .empty;
        for (values) |claim| {
            if (!(try seen.getOrPut(state.arena, claim)).found_existing) try deduped.append(state.arena, claim);
        }
        return deduped.items;
    }

    fn deriveEffects(state: *Projection, value: ?Json, capabilities_value: []const []const u8) Allocator.Error!authority.Effects {
        const raw = value orelse Json{ .object = .empty };
        var result: authority.Effects = .{ .tier = authority.infer(capabilities_value) };
        var conservative = raw != .object;
        for (capabilities_value) |claim| if (eq(u8, claim, "*")) {
            conservative = true;
            break;
        };
        if (raw != .object) try state.warn(.invalid_effect_declaration, null, "Frontmatter effects must be an object; using conservative effects");
        inline for (.{ "reads", "writes" }) |member| {
            if (field(raw, member)) |declared| {
                if (try strings(state.arena, declared)) |paths| {
                    @field(result, member) = paths;
                } else {
                    conservative = true;
                    try state.warn(.invalid_effect_declaration, null, "Frontmatter effects." ++ member ++ " must be a string array; using the conservative wildcard");
                }
            }
        }
        if (field(raw, "tier")) |declared| {
            if (asEnum(@TypeOf(result.tier), declared)) |tier| {
                if (@backingInt(tier) < @backingInt(result.tier)) {
                    const message = try std.fmt.allocPrint(state.arena, "Effect tier {s} under-classifies declared authority; using {s}", .{ @tagName(tier), @tagName(result.tier) });
                    try state.warn(.invalid_effect_tier, null, message);
                } else result.tier = tier;
            } else {
                result.tier = .irreversible;
                try state.warn(.invalid_effect_tier, null, "Ignoring invalid effects.tier; using irreversible");
            }
        }
        if (field(raw, "mode")) |declared| {
            if (asEnum(@TypeOf(result.mode), declared)) |mode| {
                result.mode = mode;
            } else {
                conservative = true;
                try state.warn(.invalid_effect_declaration, null, "Frontmatter effects.mode must be hermetic or expected; using expected");
            }
        }
        if (field(raw, "onConflict")) |declared| {
            if (asEnum(@TypeOf(result.onConflict), declared)) |mode| {
                result.onConflict = mode;
            } else {
                conservative = true;
                try state.warn(.invalid_effect_declaration, null, "Frontmatter effects.onConflict must be serialize, lane, or fail; using serialize");
            }
        }
        if (conservative) {
            result.reads = &.{"**"};
            result.writes = &.{"**"};
            result.mode = .expected;
            result.tier = .irreversible;
        }
        return result;
    }

    fn deriveSandbox(state: *Projection, value: Json, raw_placement: ?Json) Allocator.Error!?budget_types.SandboxSelection {
        if (value != .object) return null;
        if (raw_placement) |declared| if (!eq(u8, asString(declared) orelse "", "sandbox")) return null;
        const provider = asEnum(budget_types.SandboxProvider, field(value, "provider") orelse .null) orelse return null;
        var result: budget_types.SandboxSelection = .{ .provider = provider };
        for (value.object.keys()) |key| {
            if (!oneOf(key, &.{ "provider", "network", "cpus", "memoryMib", "timeoutSecs" })) return null;
        }
        if (field(value, "network")) |network| {
            if (asString(network)) |selection| {
                if (eq(u8, selection, "none")) result.network = .none else if (eq(u8, selection, "open")) result.network = .open else return null;
            } else {
                if (network != .object or network.object.count() != 1) return null;
                const allowed = (try strings(state.arena, field(network, "allow") orelse .null)) orelse return null;
                for (allowed) |host| if (!validHost(host)) return null;
                result.network = .{ .allow = allowed };
            }
        }
        if (field(value, "cpus")) |cpus| result.cpus = positive(cpus) orelse return null;
        if (field(value, "memoryMib")) |memory| result.memory_mib = positiveInteger(memory) orelse return null;
        if (field(value, "timeoutSecs")) |time| result.timeout_secs = positiveInteger(time) orelse return null;
        return result;
    }

    fn modelInvocable(state: *Projection, fields: Json) Allocator.Error!bool {
        const value = field(fields, "disable-model-invocation") orelse return true;
        if (value == .bool) return !value.bool;
        const text = asString(value) orelse "";
        if (eq(u8, text, "true")) return false;
        if (eq(u8, text, "false")) return true;
        try state.warn(.invalid_model_invocation, null, "Disabling model invocation; disable-model-invocation must be a boolean");
        return false;
    }

    fn standard(state: *Projection, fields: Json) Allocator.Error!void {
        if (field(fields, "license")) |license| if (license != .string) try state.warn(.invalid_license, null, "Frontmatter license must be a string when provided");
        if (field(fields, "compatibility")) |value| {
            if (value != .string or shorten(value.string, 500).len != value.string.len)
                try state.warn(.invalid_compatibility, null, "Frontmatter compatibility must be a string of at most 500 characters");
        }
        if (field(fields, "metadata")) |value| if (!metadata(value)) try state.warn(.invalid_metadata, null, "Frontmatter metadata must be a string-to-string mapping");
    }

    fn knownFields(state: *Projection, fields: Json) Allocator.Error!void {
        for ([_][]const u8{ "input", "schema" }) |key| {
            if (field(fields, key) != null) try state.warn(.unsupported_input_schema, null, try std.fmt.allocPrint(state.arena, "Ignoring unsupported markdown flow {s} frontmatter", .{key}));
        }
        for (fields.object.keys()) |key| {
            if (!oneOf(key, &.{ "name", "description", "license", "compatibility", "allowed-tools", "flows", "model", "effort", "capabilities", "effects", "placement", "sandbox", "budget", "deadline", "metadata", "disable-model-invocation", "input", "schema" })) {
                try state.warn(.unknown_frontmatter_key, null, try std.fmt.allocPrint(state.arena, "Unknown frontmatter key: {s}", .{key}));
            }
        }
    }
};

const JsBudget = struct {
    tokens: ?u64 = null,
    milliseconds: ?u64 = null,
    usd: ?f64 = null,
    onExceeded: ?budget_types.BudgetOnExceeded = null,
    deadline: ?f64 = null,
};

fn decodeBudget(value: Json) ?JsBudget {
    if (value != .object) return null;
    for (value.object.keys()) |key| if (!oneOf(key, &.{ "tokens", "milliseconds", "usd", "onExceeded" })) return null;
    var budget: JsBudget = .{};
    if (field(value, "tokens")) |tokens| budget.tokens = positiveInteger(tokens) orelse return null;
    if (field(value, "milliseconds")) |ms| budget.milliseconds = positiveInteger(ms) orelse return null;
    if (field(value, "usd")) |usd| budget.usd = positive(usd) orelse return null;
    if (field(value, "onExceeded")) |policy| budget.onExceeded = asEnum(budget_types.BudgetOnExceeded, policy) orelse return null;
    if (budget.tokens == null and budget.milliseconds == null and budget.usd == null) return null;
    return budget;
}

fn decodeDeadline(value: Json) ?f64 {
    if (positiveInteger(value)) |ms| return @floatFromInt(ms);
    const text = trim(asString(value) orelse return null);
    return (budget_types.DurationInput{ .text = text }).deadline() catch null;
}

fn positiveInteger(value: Json) ?u64 {
    const number = positive(value) orelse return null;
    if (@floor(number) != number or number > @as(f64, @floatFromInt(budget_types.max_safe_integer))) return null;
    return @intFromFloat(number);
}

fn positive(value: Json) ?f64 {
    const number: f64 = switch (value) {
        .integer => @floatFromInt(value.integer),
        .float => value.float,
        .string, .number_string => |text| std.fmt.parseFloat(f64, trim(text)) catch return null,
        else => return null,
    };
    return if (number > 0 and std.math.isFinite(number)) number else null;
}

fn validHost(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    const hostname = if (std.mem.startsWith(u8, host, "*.")) host[2..] else host;
    var segments = std.mem.splitScalar(u8, hostname, '.');
    while (segments.next()) |segment| {
        if (segment.len == 0 or segment.len > 63 or segment[0] == '-' or segment[segment.len - 1] == '-') return false;
        for (segment) |char| if (!std.ascii.isAlphanumeric(char) and char != '-') return false;
    }
    return true;
}

fn validModel(value: Json) bool {
    if (value == .string) return trim(value.string).len != 0;
    if (value != .array or value.array.items.len == 0) return false;
    for (value.array.items) |seat| if (seat != .string or trim(seat.string).len == 0) return false;
    return true;
}

fn metadata(value: Json) bool {
    if (value != .object) return false;
    for (value.object.values()) |entry| if (entry != .string) return false;
    return true;
}

fn shorten(text: []const u8, max: usize) []const u8 {
    const validated = std.unicode.Utf8View.init(text) catch return "";
    var points = validated.iterator();
    for (0..max) |_| if (points.nextCodepointSlice() == null) return text;
    return text[0..points.i];
}

fn oneOf(value: []const u8, names: []const []const u8) bool {
    for (names) |key| if (eq(u8, value, key)) return true;
    return false;
}

fn asString(value: Json) ?[]const u8 {
    return if (value == .string) value.string else null;
}

fn asEnum(comptime T: type, value: Json) ?T {
    return std.meta.stringToEnum(T, asString(value) orelse return null);
}

fn strings(allocator: Allocator, value: Json) Allocator.Error!?[]const []const u8 {
    if (value != .array) return null;
    for (value.array.items) |item| if (item != .string) return null;
    const result = try allocator.alloc([]const u8, value.array.items.len);
    for (value.array.items, result) |item, *output| output.* = item.string;
    return result;
}

fn Option(comptime T: type) type {
    return struct {
        _id: []const u8 = "Option",
        _tag: []const u8,
        value: ?T,

        fn init(value: ?T) @This() {
            return .{ ._tag = if (value == null) "None" else "Some", .value = value };
        }
    };
}

fn encode(allocator: Allocator, descriptor: anytype) Error!Json {
    const wire = try std.json.Stringify.valueAlloc(allocator, descriptor, .{ .emit_null_optional_fields = false });
    defer allocator.free(wire);
    return std.json.parseFromSliceLeaky(Json, allocator, wire, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Unknown,
    };
}

test "Markdown projects bounded metadata and conservative authority without evaluating its body" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const source =
        \\---
        \\{"name":"other","description":"Describe the flow","flows":"Read\u00a0List",
        \\ "capabilities":["fs:write:build/out","fs:write:build/out"],
        \\ "effects":{"reads":["src/**"],"tier":"sealed","onConflict":"lane"},
        \\ "model":["fast","default"],"placement":"sandbox",
        \\ "sandbox":{"provider":"container","network":{"allow":["*.example.invalid"]},"cpus":"0.5"},
        \\ "budget":{"tokens":"1000","onExceeded":"park"},"deadline":"30 minutes",
        \\ "disable-model-invocation":"true"}
        \\---
        \\Use a report.
    ;
    const digest = try @import("../crypto.zig").Digest.standard.digest(source);
    const entry: discovery.Entry = .{
        .filename = "flow.mdx",
        .path = "/workspace/actions/task/flow.mdx",
        .directory = "/workspace/actions/task",
        .root = "/workspace/actions",
        .path_name = "task",
        .metadata = source,
        .content_digest = digest,
        .source = .{ .name = "project", .root = "/workspace/actions" },
    };
    var projector: Projector = .{ .frontmatter = json_frontmatter };
    const service = projector.service();
    const projected = try service.project(service.context, memory.allocator(), std.testing.io, entry);
    const admitted = try registry.Descriptor.admit(memory.allocator(), projected.descriptor.?);
    try std.testing.expectEqualStrings("task", admitted.name);
    try std.testing.expect(!admitted.model_invocable);
    try std.testing.expectEqual(digest, admitted.content_digest.?);
    try std.testing.expectEqual(@as(usize, 2), projected.warnings.len);
    try std.testing.expectEqual(registry.WarningCode.name_field_ignored, projected.warnings[0].code);
    try std.testing.expectEqual(registry.WarningCode.invalid_effect_tier, projected.warnings[1].code);
    try std.testing.expectEqual(@as(usize, 1), field(admitted.value, "capabilities").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 2), field(admitted.value, "flows").?.array.items.len);
    try std.testing.expectEqualStrings("compensable", field(field(admitted.value, "effects").?, "tier").?.string);
    try std.testing.expectEqual(@as(f64, 1_800_000), positive(field(field(admitted.value, "budget").?, "deadline").?).?);
    const prompt = try render(allocator, source, entry.directory, "tabular");
    defer allocator.free(prompt);
    try std.testing.expect(std.mem.startsWith(u8, prompt, "Use a report.\n\nSupporting skill resources"));
    try std.testing.expect(std.mem.endsWith(u8, prompt, "</skill_resources>\n\ntabular"));

    var invalid = entry;
    invalid.metadata = "---\n{\"description\":\"No\",\"capabilities\":{\"reads\":true}}\n---\n";
    const rejected = try service.project(service.context, memory.allocator(), std.testing.io, invalid);
    try std.testing.expect(rejected.descriptor == null);
    try std.testing.expectEqual(registry.WarningCode.invalid_capabilities, rejected.warnings[0].code);
    invalid.metadata = "---\n{\"description\":\"No\",\"deadline\":\"later\"}\n---\n";
    const no_deadline = try service.project(service.context, memory.allocator(), std.testing.io, invalid);
    try std.testing.expect(no_deadline.descriptor == null);
    try std.testing.expectEqual(registry.WarningCode.invalid_deadline, no_deadline.warnings[1].code);
}

test {
    _ = @import("yaml_frontmatter.zig");
}
