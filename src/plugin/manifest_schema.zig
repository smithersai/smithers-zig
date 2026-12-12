//! Closed data schema for plugin.json, including inert UI contribution metadata.
const std = @import("std");

pub const Pattern = enum {
    any,
    name,
    plugin,
    definition,
    qualified,
    flow,
    version,
    relative,
    view_path,
    query,
    field,
    slash,
};

pub const Text = struct { pattern: Pattern = .any, min: usize = 0, max: usize = std.math.maxInt(usize) };
pub const Field = struct { name: []const u8, rule: *const Schema, optional: bool = false };
pub const Schema = union(enum) {
    json,
    text: Text,
    integer,
    boolean,
    literal_true,
    literal_one,
    choose: []const []const u8,
    array: struct { item: *const Schema, max: usize },
    record: struct { key: Pattern, value: *const Schema },
    object: []const Field,
    union_of: []const *const Schema,
};

fn required(field: []const u8, rule: *const Schema) Field {
    return .{ .name = field, .rule = rule };
}

fn optional(field: []const u8, rule: *const Schema) Field {
    return .{ .name = field, .rule = rule, .optional = true };
}

fn list(item: *const Schema, max: usize) Schema {
    return .{ .array = .{ .item = item, .max = max } };
}

fn string(pattern: Pattern, min: usize, max: usize) Schema {
    return .{ .text = .{ .pattern = pattern, .min = min, .max = max } };
}

const json: Schema = .json;
const integer: Schema = .integer;
const boolean: Schema = .boolean;
const literal_true: Schema = .literal_true;
const literal_one: Schema = .literal_one;
const any_string = string(.any, 0, std.math.maxInt(usize));
const required_text = string(.any, 1, std.math.maxInt(usize));
const name = string(.name, 1, 40);
const plugin = string(.plugin, 2, 40);
const qualified = string(.qualified, 1, 235);
const flow = string(.flow, 1, 256);
const version = string(.version, 1, std.math.maxInt(usize));
const range = string(.any, 1, 64);
const capability = string(.any, 1, 128);
const title = string(.any, 1, 80);
const prose = string(.any, 1, 1024);
const when = string(.any, 0, 256);
const relative = string(.relative, 1, 256);
const view_path = string(.view_path, 0, 128);
const query = string(.query, 1, 105);
const slash_name = string(.slash, 1, 32);
const key_name = string(.any, 0, 32);

const minimum: Schema = .{ .choose = &.{ "anyone", "guest", "member", "maintainer", "admin" } };
const size: Schema = .{ .choose = &.{ "inline", "side", "full" } };
const sizes = list(&size, 3);
const app_scope: Schema = .{ .choose = &.{ "app", "repository" } };
const storage_scope: Schema = .{ .choose = &.{ "person", "repository" } };
const args: Schema = .{ .record = .{ .key = .field, .value = &json } };

const local_event: Schema = .{ .object = &.{ required("name", &name), required("local", &literal_true) } };
const flow_event: Schema = .{ .object = &.{
    required("name", &name), optional("payload", &json), required("flow", &flow), required("args", &args),
} };
const event: Schema = .{ .union_of = &.{ &flow_event, &local_event } };
const events = list(&event, 32);
const reads = list(&query, 16);

const blocks_kind: Schema = .{ .choose = &.{"blocks"} };
const view_kind: Schema = .{ .choose = &.{"view"} };
const app_kind: Schema = .{ .choose = &.{"app"} };
const component_kind: Schema = .{ .choose = &.{"component"} };
const block_renderer: Schema = .{ .object = &.{
    required("kind", &blocks_kind), required("blocks", &list(&json, 32)),
} };
const view_renderer: Schema = .{ .object = &.{ required("kind", &view_kind), required("module", &relative) } };
const app_renderer: Schema = .{ .object = &.{ required("kind", &app_kind), required("module", &relative) } };
const component_renderer: Schema = .{ .object = &.{ required("kind", &component_kind), required("export", &required_text) } };
const render: Schema = .{ .union_of = &.{ &block_renderer, &view_renderer, &app_renderer, &component_renderer } };

const view: Schema = .{ .object = &.{
    required("id", &qualified),    required("title", &title),
    required("scope", &app_scope), required("path", &view_path),
    required("sizes", &sizes),     required("minimum", &minimum),
    required("render", &render),   optional("reads", &reads),
    optional("events", &events),
} };

const location: Schema = .{ .choose = &.{ "shell.header", "shell.nav", "app.home", "repo.tabs", "branch.pane", "item.pane" } };
const slot: Schema = .{ .object = &.{
    required("slot", &location),   required("id", &qualified),  optional("order", &integer), optional("when", &when),
    required("minimum", &minimum), required("render", &render), optional("reads", &reads),   optional("events", &events),
} };

const slash: Schema = .{ .object = &.{
    required("name", &slash_name), optional("fields", &list(&any_string, 16)), optional("hidden", &list(&any_string, 16)),
} };
const command: Schema = .{ .object = &.{
    required("id", &qualified), required("flow", &flow),   required("title", &title),     required("minimum", &minimum),
    optional("args", &args),    optional("slash", &slash), optional("palette", &boolean),
} };

const command_key: Schema = .{ .object = &.{
    required("key", &key_name), optional("when", &when), required("command", &qualified),
} };
const event_key: Schema = .{ .object = &.{
    required("key", &key_name), required("when", &when), required("event", &name), optional("fields", &args),
} };
const keybinding: Schema = .{ .union_of = &.{ &command_key, &event_key } };

const card: Schema = .{ .object = &.{
    required("kind", &qualified), required("payload", &json), required("sizes", &sizes), required("render", &render),
} };
const setting: Schema = .{ .object = &.{
    required("key", &qualified), required("title", &title),  required("scope", &storage_scope),
    required("schema", &json),   required("default", &json), required("minimum", &minimum),
} };
const trigger: Schema = .{ .object = &.{
    required("on", &string(.any, 0, 128)), required("flow", &flow), required("title", &title), optional("over", &list(&flow, 32)),
} };
const hook_kind: Schema = .{ .choose = &.{ "collect", "select", "narrow", "guard", "observe" } };
const hook_taps: Schema = .{ .choose = &.{ "built-in", "repository", "any" } };
const hook: Schema = .{ .object = &.{
    required("id", &qualified), required("title", &title),    required("kind", &hook_kind),   required("input", &json),
    required("output", &json),  required("taps", &hook_taps), optional("deadline", &integer),
} };
const flow_tap: Schema = .{ .object = &.{ required("hook", &qualified), required("flow", &flow) } };
const value_tap: Schema = .{ .object = &.{ required("hook", &qualified), required("value", &json) } };
const tap: Schema = .{ .union_of = &.{ &flow_tap, &value_tap } };
const model_default: Schema = .{ .choose = &.{ "agent", "judge", "renderer" } };
const model_role: Schema = .{ .object = &.{
    required("role", &qualified), required("title", &title), required("default", &model_default),
} };
const records: Schema = .{ .object = &.{
    required("collection", &qualified), required("scope", &storage_scope), required("schema", &json),
} };

const plugin_ranges: Schema = .{ .record = .{ .key = .plugin, .value = &range } };
const requires: Schema = .{ .object = &.{ required("api", &range), optional("plugins", &plugin_ranges) } };
const user_only: Schema = .{ .record = .{ .key = .flow, .value = &prose } };
const egress: Schema = .{ .object = &.{
    required("secrets", &list(&required_text, 64)), required("origins", &list(&required_text, 64)),
} };
const definitions: Schema = .{ .record = .{ .key = .definition, .value = &json } };

pub const maximum_entries_per_point = 64;
const points: Schema = .{ .object = &.{
    optional("views", &list(&view, maximum_entries_per_point)),
    optional("slots", &list(&slot, maximum_entries_per_point)),
    optional("commands", &list(&command, maximum_entries_per_point)),
    optional("keybindings", &list(&keybinding, maximum_entries_per_point)),
    optional("cards", &list(&card, maximum_entries_per_point)),
    optional("settings", &list(&setting, maximum_entries_per_point)),
    optional("triggers", &list(&trigger, maximum_entries_per_point)),
    optional("hooks", &list(&hook, maximum_entries_per_point)),
    optional("taps", &list(&tap, maximum_entries_per_point)),
    optional("modelRoles", &list(&model_role, 8)),
    optional("records", &list(&records, 16)),
} };

pub const root: Schema = .{ .object = &.{
    required("apiVersion", &literal_one),                                    required("id", &plugin),                                   required("version", &version),
    required("title", &title),                                               required("description", &prose),                           required("requires", &requires),
    required("capabilities", &list(&capability, maximum_entries_per_point)), optional("uses", &list(&flow, maximum_entries_per_point)), optional("flows", &list(&relative, 16)),
    optional("skills", &list(&relative, 16)),                                optional("owns", &list(&name, 64)),                        optional("userOnly", &user_only),
    optional("egress", &egress),                                             optional("$defs", &definitions),                           optional("contributes", &points),
} };

pub fn matches(pattern: Pattern, value: []const u8) bool {
    return switch (pattern) {
        .any => true,
        .name => words(value, 1, 40, .lower, "-"),
        .plugin => words(value, 2, 40, .lower, "-"),
        .definition => words(value, 1, 64, .letter, "_-"),
        .qualified => qualifiedName(value, .qualified),
        .flow => qualifiedName(value, .flow),
        .version => validVersion(value),
        .relative => relativePath(value),
        .view_path => value.len == 0 or relativePath(value),
        .query => queryName(value),
        .field => words(value, 1, 64, .field, "_-"),
        .slash => words(value, 1, 32, .lower, ".-"),
    };
}

const First = enum { lower, letter, field, lower_digit, alnum };

fn words(value: []const u8, min: usize, max: usize, first: First, punctuation: []const u8) bool {
    if (value.len < min or value.len > max) return false;
    const valid = switch (first) {
        .lower => std.ascii.isLower(value[0]),
        .letter => std.ascii.isAlphabetic(value[0]),
        .field => std.ascii.isAlphabetic(value[0]) or value[0] == '_',
        .lower_digit => std.ascii.isLower(value[0]) or std.ascii.isDigit(value[0]),
        .alnum => std.ascii.isAlphanumeric(value[0]),
    };
    if (!valid) return false;
    for (value[1..]) |byte| {
        if (std.mem.indexOfScalar(u8, punctuation, byte) != null or std.ascii.isDigit(byte)) continue;
        const letters = first == .letter or first == .field or first == .alnum;
        if (if (letters) !std.ascii.isAlphabetic(byte) else !std.ascii.isLower(byte)) return false;
    }
    return true;
}

const QualifiedKind = enum { qualified, flow };

fn qualifiedName(value: []const u8, kind: QualifiedKind) bool {
    var parts = std.mem.splitScalar(u8, value, '/');
    const first = parts.next() orelse return false;
    if (kind == .qualified and !matches(.plugin, first)) return false;
    if (kind == .flow and !words(first, 1, 256, .lower, "-")) return false;
    var count: usize = 0;
    while (parts.next()) |part| {
        count += 1;
        if (count > 3) return false;
        if (kind == .qualified and !words(part, 1, 64, .lower_digit, ".-")) return false;
        if (kind == .flow and !words(part, 1, 256, .alnum, ".-")) return false;
    }
    return kind == .flow or count != 0;
}

fn queryName(value: []const u8) bool {
    const slash_at = std.mem.indexOfScalar(u8, value, '/') orelse return false;
    const prefix = value[0..slash_at];
    if (!std.mem.eql(u8, prefix, "core") and !matches(.plugin, prefix)) return false;
    return words(value[slash_at + 1 ..], 1, 64, .lower, "-");
}

fn validVersion(value: []const u8) bool {
    var parts = std.mem.splitScalar(u8, value, '.');
    for (0..3) |_| {
        const part = parts.next() orelse return false;
        if (part.len == 0) return false;
        for (part) |byte| if (!std.ascii.isDigit(byte)) return false;
    }
    return parts.next() == null;
}

fn relativePath(value: []const u8) bool {
    var parts = std.mem.splitScalar(u8, value, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
        for (part) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "._@+-", byte) == null) return false;
        }
    }
    return true;
}
