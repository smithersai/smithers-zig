//! Projects metadata from a literal default module declaration without running it.
const std = @import("std");
const authority = @import("authority.zig");
const budget_types = @import("../core/limits.zig");
const skill = @import("../core/skill.zig");
const placement = @import("../core/placement.zig");
const lexer = @import("module_scan_tokens.zig");
const syntax = @import("module_metadata_syntax.zig");
const schema = @import("module_metadata_schema.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = syntax.Error;
pub const ModuleMetadataError = error{
    MissingDescription,
    InvalidBudget,
    UnverifiedModuleAuthority,
    UncheckedRuntimeMetadata,
};

pub const Limits = struct {
    bytes: usize = 128 * 1024,
    tokens: usize = 32_768,
    fields: usize = 256,
    collection: usize = 256,
    schema_depth: usize = 8,
};

pub const Issue = struct {
    code: enum {
        missing_declaration,
        missing_description,
        undeclared_record_key,
        ambiguous_member,
        unreadable_capabilities,
        unverified_delegation,
        unreadable_effects,
        unreadable_effect_member,
        unknown_effect_member,
        invalid_effect_policy,
        invalid_effect_tier,
        under_classified_tier,
        unreadable_payload,
        invalid_model,
        invalid_model_visibility,
        invalid_budget,
        unchecked_runtime_field,
    },
    member: ?[]const u8 = null,
    byte_offset: ?usize = null,
};

pub const Budget = union(enum) { absent, declared: budget_types.Budget, refused };

pub const Metadata = struct {
    description: ?[]const u8 = null,
    has_input: bool = false,
    input_document: ?Json = null,
    has_output: bool = false,
    model: ?Json = null,
    flows: []const []const u8 = &.{},
    capabilities: []const []const u8 = &.{"*"},
    effects: authority.Effects = conservative(.serialize),
    placement: ?placement.Name = null,
    model_invocable: bool = true,
    budget: Budget = .absent,
    prompt: bool = false,
    declares_name: bool = false,
    declared_name: ?[]const u8 = null,
    tag: ?[]const u8 = null,
    issues: []const Issue = &.{},
    authority_verified: bool = false,
    unchecked_runtime_metadata: bool = false,

    /// A catalog can show warnings while declining a metadata-only approval.
    /// Executable loading has independent closure and runtime checks.
    pub fn checkAdmission(metadata: Metadata) ModuleMetadataError!void {
        if (metadata.budget == .refused) return error.InvalidBudget;
        if (metadata.description == null) return error.MissingDescription;
        if (!metadata.authority_verified) return error.UnverifiedModuleAuthority;
        if (metadata.unchecked_runtime_metadata) return error.UncheckedRuntimeMetadata;
    }
};

/// The caller supplies the arena for all metadata fields and schema documents.
pub fn read(allocator: Allocator, io: Io, source: []const u8, limits: Limits) Error!Metadata {
    try io.checkCancel();
    if (source.len > limits.bytes) return error.MetadataLimit;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const text = @import("module_closure.zig").decode(temporary, source, limits.bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MetadataLimit,
    };
    const scanned = try lexer.tokenize(temporary, io, text, .likely, limits.tokens);
    var state: Reader = .{ .allocator = allocator, .scratch = temporary, .source = text, .limits = limits };
    state.metadata.placement = try state.placement(scanned.items);
    const declaration = syntax.declaration(scanned.items) orelse {
        try state.issue(.missing_declaration, null, null);
        state.metadata.issues = state.issues.items;
        return state.metadata;
    };
    const properties = try syntax.fields(temporary, declaration.fields, limits.fields);
    try state.project(properties, declaration, scanned.items);
    try io.checkCancel();
    state.metadata.issues = state.issues.items;
    return state.metadata;
}

const IssueCode = @FieldType(Issue, "code");
const Reader = struct {
    allocator: Allocator,
    scratch: Allocator,
    source: []const u8,
    limits: Limits,
    metadata: Metadata = .{},
    issues: std.ArrayList(Issue) = .empty,

    fn issue(reader: *Reader, code: IssueCode, member: ?[]const u8, position: ?usize) Error!void {
        const owned = if (member) |name| try reader.allocator.dupe(u8, name) else null;
        try reader.issues.append(reader.allocator, .{ .code = code, .member = owned, .byte_offset = position });
    }

    fn project(reader: *Reader, properties: syntax.Fields, declaration: syntax.Declaration, tokens: syntax.Tokens) Error!void {
        const a = reader.allocator;
        reader.metadata.authority_verified = properties.unknown_at == null;
        if (properties.unknown_at) |position| try reader.issue(.ambiguous_member, null, position);
        reader.metadata.description = try reader.text(properties, "description");
        if (reader.metadata.description == null) try reader.issue(.missing_description, "description", null);
        reader.metadata.declares_name = properties.get("name") != null;
        reader.metadata.declared_name = try reader.text(properties, "name");
        if (declaration.tag) |tag| reader.metadata.tag = try syntax.string(a, &.{tag});
        reader.metadata.has_input = properties.get("input") != null or properties.get("payload") != null or properties.unknown_at != null;
        reader.metadata.has_output = properties.get("output") != null or properties.get("success") != null or properties.unknown_at != null;
        reader.metadata.prompt = properties.get("prompt") != null and properties.get("body") == null and properties.unknown_at == null;
        if (properties.get("payload")) |value| {
            if (properties.unknown_at == null) {
                reader.metadata.input_document = schema.document(a, reader.source, tokens, value.tokens, reader.limits.fields, reader.limits.schema_depth) catch |err| switch (err) {
                    error.MetadataLimit => null,
                    else => |cause| return cause,
                };
                if (reader.metadata.input_document == null) try reader.issue(.unreadable_payload, "payload", value.offset);
            }
        }
        try reader.readModel(properties);
        if (properties.get("budget")) |budget| {
            reader.metadata.budget = if (try reader.decodeBudget(budget.tokens)) |decoded| .{ .declared = decoded } else .refused;
            if (reader.metadata.budget == .refused) try reader.issue(.invalid_budget, "budget", budget.offset);
        }
        try reader.readAuthority(properties);
        try reader.readEffects(properties.get("effects"));
        for (properties.rows) |property| {
            if (declaration.record and !oneOf(property.name, &.{
                "name",        "description", "input",    "output",         "capabilities",           "effects", "flows", "model",
                "annotations", "budget",      "deadline", "modelInvocable", "disableModelInvocation",
            })) {
                reader.metadata.unchecked_runtime_metadata = true;
                try reader.issue(.undeclared_record_key, property.name, property.offset);
            } else if (oneOf(property.name, &.{ "annotations", "deadline", "sandbox", "placement" })) {
                reader.metadata.unchecked_runtime_metadata = true;
                try reader.issue(.unchecked_runtime_field, property.name, property.offset);
            }
        }
    }

    fn text(reader: *Reader, properties: syntax.Fields, name: []const u8) Error!?[]const u8 {
        const member = properties.get(name) orelse return null;
        return syntax.string(reader.allocator, member.tokens);
    }

    fn placement(reader: *Reader, tokens: syntax.Tokens) Error!?@import("../core/placement.zig").Name {
        if (tokens.len == 0) return null;
        const token = (try syntax.string(reader.scratch, tokens[0..1])) orelse return null;
        if (oneOf(token, &.{ "use server", "use local" })) return .local;
        for ([_][]const u8{ "use client", "use sandbox", "use remote" }, [_]@import("../core/placement.zig").Name{ .client, .sandbox, .remote }) |literal, name| {
            if (std.mem.eql(u8, token, literal)) return name;
        }
        return null;
    }

    fn readModel(reader: *Reader, properties: syntax.Fields) Error!void {
        const direct = properties.get("modelInvocable");
        const inverse = properties.get("disableModelInvocation");
        const visible = if (direct) |member| syntax.boolean(member.tokens) else null;
        const disabled = if (inverse) |member| syntax.boolean(member.tokens) else null;
        if ((direct != null and visible == null) or (inverse != null and disabled == null)) {
            reader.metadata.unchecked_runtime_metadata = true;
            const invalid = if (direct != null and visible == null) direct.? else inverse.?;
            try reader.issue(.invalid_model_visibility, invalid.name, invalid.offset);
        }
        reader.metadata.model_invocable = visible orelse !(disabled orelse false);
        if (properties.get("model")) |model| {
            if (try syntax.string(reader.allocator, model.tokens)) |seat| {
                reader.metadata.model = .{ .string = seat };
            } else if (try syntax.stringArray(reader.allocator, model.tokens, reader.limits.collection)) |selected| {
                if (selected.len > 0) {
                    var array = try std.json.Array.initCapacity(reader.allocator, selected.len);
                    for (selected) |seat| array.appendAssumeCapacity(.{ .string = seat });
                    reader.metadata.model = .{ .array = array };
                }
            }
            if (reader.metadata.model == null) {
                reader.metadata.unchecked_runtime_metadata = true;
                try reader.issue(.invalid_model, "model", model.offset);
            }
        }
    }

    fn readAuthority(reader: *Reader, properties: syntax.Fields) Error!void {
        const cap_field = properties.get("capabilities");
        const declared = if (cap_field) |value| try syntax.stringArray(reader.allocator, value.tokens, reader.limits.collection) else &.{};
        const flow_field = properties.get("flows");
        const flows = if (flow_field) |value| try syntax.stringArray(reader.allocator, value.tokens, reader.limits.collection) else &.{};
        const unverified = flow_field != null and (flows == null or flows.?.len != 0);
        reader.metadata.flows = flows orelse &.{};
        if (declared == null) try reader.issue(.unreadable_capabilities, "capabilities", cap_field.?.offset);
        const narrows = unverified and cap_field != null and declared != null and properties.unknown_at == null;
        if (unverified and !narrows) try reader.issue(.unverified_delegation, "flows", flow_field.?.offset);
        if (unverified or declared == null or properties.unknown_at != null) reader.metadata.authority_verified = false;
        reader.metadata.capabilities = if (narrows)
            try unique(reader.allocator, declared.?)
        else if (!reader.metadata.authority_verified)
            &.{"*"}
        else
            declared.?;
    }

    fn readEffects(reader: *Reader, field: ?syntax.Field) Error!void {
        var result: authority.Effects = .{ .tier = authority.infer(reader.metadata.capabilities) };
        var widen = oneOf("*", reader.metadata.capabilities);
        if (field) |member| {
            const tokens = member.tokens;
            const inside = if (syntax.is(syntax.at(tokens, 0), "Effects") and syntax.is(syntax.at(tokens, 1), ".") and
                syntax.is(syntax.at(tokens, 2), "make"))
                syntax.unwrap(tokens[3..], "(")
            else
                tokens;
            const object = if (inside) |value| syntax.unwrap(value, "{") else null;
            var rows: ?syntax.Fields = null;
            if (object) |body| rows = try syntax.fields(reader.scratch, body, reader.limits.fields);
            if (rows == null or rows.?.unknown_at != null) {
                try reader.issue(.unreadable_effects, "effects", member.offset);
                reader.metadata.authority_verified = false;
                reader.metadata.effects = conservative(.serialize);
                return;
            }
            const effects = rows.?;
            for (effects.rows) |value| {
                if (oneOf(value.name, &.{ "reads", "writes", "mode", "onConflict", "tier" })) continue;
                widen = true;
                reader.metadata.authority_verified = false;
                try reader.issue(.unknown_effect_member, value.name, value.offset);
            }
            inline for (.{ "reads", "writes" }) |name| {
                if (effects.get(name)) |value| {
                    if (try syntax.stringArray(reader.allocator, value.tokens, reader.limits.collection)) |paths| {
                        @field(result, name) = paths;
                    } else {
                        widen = true;
                        reader.metadata.authority_verified = false;
                        try reader.issue(.unreadable_effect_member, name, value.offset);
                    }
                }
            }
            if (effects.get("tier")) |value| {
                if (try reader.enumValue(@TypeOf(result.tier), value)) |tier| {
                    if (@backingInt(tier) < @backingInt(result.tier)) {
                        try reader.issue(.under_classified_tier, "tier", value.offset);
                    } else result.tier = tier;
                } else {
                    result.tier = .irreversible;
                    reader.metadata.authority_verified = false;
                    try reader.issue(.invalid_effect_tier, "tier", value.offset);
                }
            }
            var policy_issue: ?syntax.Field = null;
            if (effects.get("mode")) |value| {
                if (try reader.enumValue(@TypeOf(result.mode), value)) |mode| result.mode = mode else policy_issue = value;
            }
            if (effects.get("onConflict")) |value| {
                if (try reader.enumValue(@TypeOf(result.onConflict), value)) |conflict| result.onConflict = conflict else {
                    policy_issue = policy_issue orelse value;
                }
            }
            if (policy_issue) |value| {
                widen = true;
                reader.metadata.authority_verified = false;
                try reader.issue(.invalid_effect_policy, value.name, value.offset);
            }
        }
        reader.metadata.effects = if (widen) conservative(result.onConflict) else result;
    }

    fn enumValue(reader: *Reader, comptime Enum: type, member: syntax.Field) Error!?Enum {
        const literal = (try syntax.string(reader.scratch, member.tokens)) orelse return null;
        return std.meta.stringToEnum(Enum, literal);
    }

    fn decodeBudget(reader: *Reader, tokens: syntax.Tokens) Error!?budget_types.Budget {
        const inside = syntax.unwrap(tokens, "{") orelse return null;
        const fields = try syntax.fields(reader.scratch, inside, reader.limits.fields);
        if (fields.unknown_at != null) return null;
        var result: budget_types.Budget = .{};
        for (fields.rows) |member| {
            const key = member.name;
            if (std.mem.eql(u8, key, "onExceeded")) {
                result.on_exceeded = (try reader.enumValue(budget_types.BudgetOnExceeded, member)) orelse return null;
                continue;
            }
            if (!oneOf(key, &.{ "tokens", "milliseconds", "usd" })) return null;
            const value = (try reader.budgetNumber(member.tokens)) orelse return null;
            if (value <= 0) return null;
            if (std.mem.eql(u8, key, "usd")) {
                result.usd = value;
                continue;
            }
            if (@floor(value) != value or value > @as(f64, @floatFromInt(budget_types.max_safe_integer))) return null;
            if (std.mem.eql(u8, key, "tokens")) result.tokens = @intFromFloat(value) else result.milliseconds = @intFromFloat(value);
        }
        result.validate() catch return null;
        return result;
    }

    fn budgetNumber(reader: *Reader, tokens: syntax.Tokens) Error!?f64 {
        if (syntax.number(reader.source, tokens)) |literal| return literal;
        if (tokens.len == 0) return null;
        const literal = try syntax.string(reader.scratch, tokens);
        const fallback = reader.source[tokens[0].raw_start..tokens[tokens.len - 1].raw_end];
        const value = skill.trimWhitespace(literal orelse fallback);
        if (value.len >= 2 and value[0] == '0') {
            const radix: u8 = switch (std.ascii.toLower(value[1])) {
                'b' => 2,
                'o' => 8,
                'x' => 16,
                else => 0,
            };
            if (radix != 0) {
                if (value.len == 2) return null;
                var number: f64 = 0;
                for (value[2..]) |byte| {
                    const digit = std.fmt.charToDigit(byte, radix) catch return null;
                    number = number * @as(f64, @floatFromInt(radix)) + @as(f64, @floatFromInt(digit));
                }
                return if (std.math.isFinite(number)) number else null;
            }
        }
        return syntax.decimal(if (value.len > 0 and value[0] == '+') value[1..] else value, true);
    }
};

fn oneOf(value: []const u8, alternatives: []const []const u8) bool {
    for (alternatives) |entry| if (std.mem.eql(u8, value, entry)) return true;
    return false;
}

fn unique(allocator: Allocator, input: []const []const u8) Error![]const []const u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    var result: std.ArrayList([]const u8) = .empty;
    for (input) |item| if (!(try seen.getOrPut(allocator, item)).found_existing) try result.append(allocator, item);
    return result.items;
}

fn conservative(conflict: @FieldType(authority.Effects, "onConflict")) authority.Effects {
    return .{ .reads = &.{"**"}, .writes = &.{"**"}, .mode = .expected, .onConflict = conflict, .tier = .irreversible };
}

test {
    _ = @import("module_metadata_conformance.zig");
}
