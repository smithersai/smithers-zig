//! Portable descriptor identity for discovery, approvals, and verified source loading.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const text = @import("../capability/resource.zig");
const schema = @import("descriptor_schema.zig");

const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const Error = Allocator.Error || error{ InvalidDescriptor, DigestFailed };
pub const Kind = enum { Markdown, Module };
pub const LockfileIdentity = struct { root: []const u8, digest: [64]u8 };

pub const Descriptor = struct {
    value: Json,
    name: []const u8,
    path: []const u8,
    root: []const u8,
    source: []const u8,
    body_path: []const u8,
    body_kind: Kind,
    content_digest: ?[64]u8,
    model_invocable: bool,

    /// The caller supplies an arena whose lifetime covers the descriptor.
    pub fn admit(allocator: Allocator, input: Json) Error!Descriptor {
        var copy = try bounded.admitStrict(allocator, input, .{
            .max_bytes = 4 * 1024 * 1024,
            .max_depth = 64,
            .max_members = 10000,
            .max_nodes = 20000,
            .max_string_bytes = 1024 * 1024,
            .max_key_bytes = 4096,
        }, .{});
        errdefer copy.deinit();
        if (copy != .ok) return error.InvalidDescriptor;
        const value = copy.ok.value;
        if (value != .object) return error.InvalidDescriptor;
        const name = try requiredString(value, "name");
        const path = try requiredString(value, "path");
        const body = field(value, "body") orelse return error.InvalidDescriptor;
        const body_path = try requiredString(body, "path");
        const body_kind = std.meta.stringToEnum(Kind, try requiredString(body, "_tag")) orelse return error.InvalidDescriptor;
        const provenance = field(value, "provenance") orelse return error.InvalidDescriptor;
        const root = try textField(provenance, "root");
        const source = try requiredString(provenance, "source");
        const visible = field(value, "modelInvocable") orelse return error.InvalidDescriptor;
        if (visible != .bool) return error.InvalidDescriptor;
        const measured = if (field(body, "contentDigest")) |digest| blk: {
            if (digest != .string) return error.InvalidDescriptor;
            break :blk crypto.parseDigest(digest.string) catch return error.InvalidDescriptor;
        } else null;
        const description = field(value, "description") orelse return error.InvalidDescriptor;
        if (description != .string) return error.InvalidDescriptor;
        for ([_][]const u8{ "flows", "capabilities" }) |key| {
            const entries = field(value, key) orelse return error.InvalidDescriptor;
            if (entries != .array) return error.InvalidDescriptor;
            for (entries.array.items) |entry| if (entry != .string) return error.InvalidDescriptor;
        }
        for ([_][]const u8{ "effects", "frontmatter", "input", "output" }) |key| {
            const object = field(value, key) orelse return error.InvalidDescriptor;
            if (object != .object) return error.InvalidDescriptor;
        }
        _ = try optionValue(field(value, "model") orelse return error.InvalidDescriptor);
        _ = try optionValue(field(value, "placement") orelse return error.InvalidDescriptor);
        _ = try lockfileIdentity(value);
        return .{
            .value = value,
            .name = name,
            .path = path,
            .root = root,
            .source = source,
            .body_path = body_path,
            .body_kind = body_kind,
            .content_digest = measured,
            .model_invocable = visible.bool,
        };
    }

    /// Decode a complete descriptor from the upstream Effect JSON codec. The
    /// caller supplies an arena covering the result and the input strings.
    pub fn decodeWire(allocator: Allocator, wire: Json) Error!Descriptor {
        const value = try schema.decode(allocator, wire);
        const body = value.object.get("body").?.object;
        const provenance = value.object.get("provenance").?.object;
        return .{
            .value = value,
            .name = value.object.get("name").?.string,
            .path = value.object.get("path").?.string,
            .root = provenance.get("root").?.string,
            .source = provenance.get("source").?.string,
            .body_path = body.get("path").?.string,
            .body_kind = if (std.mem.eql(u8, body.get("_tag").?.string, "Module")) .Module else .Markdown,
            .content_digest = if (body.get("contentDigest")) |digest| digest.string[0..64].* else null,
            .model_invocable = value.object.get("modelInvocable").?.bool,
        };
    }

    pub fn declarationDigest(descriptor: Descriptor, allocator: Allocator, digester: crypto.Digest) Error![64]u8 {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const owned = arena.allocator();
        const value = descriptor.value.object;
        var body: std.json.ObjectMap = .empty;
        for ([_][]const u8{ "body", "description", "effects", "flows", "frontmatter", "input", "modelInvocable", "name", "output", "path" }) |name| {
            const entry = value.get(name) orelse return error.InvalidDescriptor;
            try body.put(owned, name, entry);
        }
        try body.put(owned, "budget", value.get("budget") orelse .null);
        if (value.get("lockfiles")) |locked| try body.put(owned, "lockfiles", locked);
        if (value.get("sandbox")) |sandbox| try body.put(owned, "sandbox", sandbox);
        try body.put(owned, "model", try optionValue(value.get("model") orelse return error.InvalidDescriptor));
        try body.put(owned, "placement", try optionValue(value.get("placement") orelse return error.InvalidDescriptor));
        var provenance: std.json.ObjectMap = .empty;
        try provenance.put(owned, "root", .{ .string = descriptor.root });
        try provenance.put(owned, "source", .{ .string = descriptor.source });
        try body.put(owned, "provenance", .{ .object = provenance });
        const claims = value.get("capabilities") orelse return error.InvalidDescriptor;
        if (claims != .array) return error.InvalidDescriptor;
        var sorted = try std.json.Array.initCapacity(owned, claims.array.items.len);
        for (claims.array.items) |claim| {
            if (claim != .string or !std.unicode.utf8ValidateSlice(claim.string)) return error.InvalidDescriptor;
            sorted.appendAssumeCapacity(claim);
        }
        std.mem.sortUnstable(Json, sorted.items, {}, compareStrings);
        try body.put(owned, "capabilities", .{ .array = sorted });
        return hash(owned, digester, .{ .object = body });
    }

    pub fn executionDigest(descriptor: Descriptor, allocator: Allocator, digester: crypto.Digest) Error!?[64]u8 {
        if (descriptor.content_digest == null) return null;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const owned = arena.allocator();
        const identity = try identityShape(owned, descriptor.value);
        var fields: std.json.ObjectMap = .empty;
        for ([_][]const u8{
            "name",      "description", "body",           "input",  "output", "model",       "flows",      "capabilities", "effects",
            "placement", "sandbox",     "modelInvocable", "budget", "path",   "frontmatter", "provenance", "lockfiles",
        }) |name| {
            if (identity.value.object.get(name)) |entry| try fields.put(owned, name, entry);
        }
        if (identity.effect_codec) {
            // Effect's ordinary Schema encoder keeps typed Options. Their
            // inherited toJSON emits `_id`, unlike the persisted JSON codec.
            for ([_][]const u8{ "model", "placement" }) |key| {
                const option = fields.getPtr(key) orelse return error.InvalidDescriptor;
                var wire = try option.object.clone(owned);
                try wire.put(owned, "_id", .{ .string = "Option" });
                option.* = .{ .object = wire };
            }
        }
        try fields.put(owned, "path", .{ .string = try underRoot(owned, descriptor.root, descriptor.path) });
        for ([_][]const u8{ "body", "input", "output" }) |key| {
            const entry = fields.getPtr(key) orelse return error.InvalidDescriptor;
            if (entry.* != .object) return error.InvalidDescriptor;
            var contents = try entry.object.clone(owned);
            for ([_][]const u8{ "path", "baseDirectory" }) |locator| {
                const value = contents.getPtr(locator) orelse continue;
                if (value.* == .string) value.string = try underRoot(owned, descriptor.root, value.string);
            }
            entry.object = contents;
        }
        const provenance = fields.getPtr("provenance") orelse return error.InvalidDescriptor;
        if (provenance.* != .object) return error.InvalidDescriptor;
        var relocated = try provenance.object.clone(owned);
        try relocated.put(owned, "root", .{ .string = "." });
        provenance.object = relocated;
        return try hash(owned, digester, .{ .object = fields });
    }
};

const IdentityShape = struct { value: Json, effect_codec: bool };

fn identityShape(allocator: Allocator, input: Json) Allocator.Error!IdentityShape {
    const value = schema.decode(allocator, input) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Native hosts historically injected partial descriptors. Those have
        // no upstream identity and retain their original native digest.
        error.InvalidDescriptor => return .{ .value = input, .effect_codec = false },
    };
    return .{ .value = value, .effect_codec = true };
}

pub fn field(value: Json, key: []const u8) ?Json {
    return if (value == .object) value.object.get(key) else null;
}

pub fn lockfileIdentity(value: Json) Error!?LockfileIdentity {
    const locks = field(value, "lockfiles") orelse return null;
    return .{
        .root = try textField(locks, "root"),
        .digest = crypto.parseDigest(try requiredString(locks, "digest")) catch return error.InvalidDescriptor,
    };
}

pub fn requiredString(value: Json, key: []const u8) Error![]const u8 {
    const string = try textField(value, key);
    if (string.len == 0) return error.InvalidDescriptor;
    return string;
}

fn textField(value: Json, key: []const u8) Error![]const u8 {
    const entry = field(value, key) orelse return error.InvalidDescriptor;
    if (entry != .string or std.mem.findScalar(u8, entry.string, 0) != null)
        return error.InvalidDescriptor;
    return entry.string;
}

fn optionValue(value: Json) Error!Json {
    const tag = try requiredString(value, "_tag");
    if (std.mem.eql(u8, tag, "None")) return .null;
    if (!std.mem.eql(u8, tag, "Some")) return error.InvalidDescriptor;
    return field(value, "value") orelse error.InvalidDescriptor;
}

fn compareStrings(_: void, left: Json, right: Json) bool {
    return text.utf16Order(left.string, right.string) == .lt;
}

fn hash(allocator: Allocator, digester: crypto.Digest, fields: Json) Error![64]u8 {
    const material = canonical.serialize(allocator, fields) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDescriptor,
    };
    defer allocator.free(material);
    return digester.digest(material) catch error.DigestFailed;
}

fn underRoot(allocator: Allocator, root: []const u8, value: []const u8) Allocator.Error![]const u8 {
    if (root.len == 0) return value;
    const windows = std.mem.startsWith(u8, root, "\\\\") or (root.len >= 3 and
        std.ascii.isAlphabetic(root[0]) and root[1] == ':' and (root[2] == '/' or root[2] == '\\'));
    const normalized = if (windows) try slashes(allocator, root) else root;
    const candidate = if (windows) try slashes(allocator, value) else value;
    const base = if (std.mem.endsWith(u8, normalized, "/")) normalized[0 .. normalized.len - 1] else normalized;
    if (std.mem.eql(u8, candidate, base)) return ".";
    if (candidate.len > base.len and std.mem.startsWith(u8, candidate, base) and candidate[base.len] == '/')
        return candidate[base.len + 1 ..];
    return value;
}

fn slashes(allocator: Allocator, value: []const u8) Allocator.Error![]u8 {
    const copy = try allocator.dupe(u8, value);
    for (copy) |*char| if (char.* == '\\') {
        char.* = '/';
    };
    return copy;
}

test {
    _ = @import("descriptor_conformance.zig");
}
