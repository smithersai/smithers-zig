//! Public flow metadata for autocomplete and the model's skills catalog.
const std = @import("std");
const registry = @import("../registry.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = registry.RegistryError || error{GrantUnavailable};
pub const Audience = enum { autocomplete, model };
pub const Entry = struct { name: []const u8, description: []const u8 };

pub const Entries = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Entry,

    pub fn deinit(entries: *Entries) void {
        entries.arena.deinit();
        entries.* = undefined;
    }
};

pub const Grant = struct {
    context: ?*anyopaque,
    /// Authorize metadata for this name and audience under the current grant.
    /// False filters one entry. An error aborts the whole projection.
    allows: *const fn (?*anyopaque, Allocator, Io, Audience, []const u8) Error!bool,
};

pub const Catalog = struct {
    registry: *registry.Registry,
    grant: Grant,

    pub fn entries(catalog: Catalog, allocator: Allocator, io: Io) Error!Entries {
        var view = try catalog.registry.view();
        defer view.deinit();
        return project(allocator, view.entries(), .autocomplete, .{ .io = io, .grant = catalog.grant });
    }

    /// The caller frees the returned XML with `allocator`.
    pub fn xml(catalog: Catalog, allocator: Allocator, io: Io) Error![]u8 {
        var view = try catalog.registry.view();
        defer view.deinit();
        var visible = try project(allocator, view.entries(), .model, .{ .io = io, .grant = catalog.grant });
        defer visible.deinit();
        const output = try render(allocator, visible.items);
        errdefer allocator.free(output);
        try io.checkCancel();
        return output;
    }
};

/// Stable UTF-16 name ordering. Entries also cover flows an operator invokes.
pub fn toEntries(allocator: Allocator, descriptors: []const registry.Descriptor) Error!Entries {
    return project(allocator, descriptors, .autocomplete, null);
}

/// The caller frees the returned XML with `allocator`.
pub fn toXml(allocator: Allocator, descriptors: []const registry.Descriptor) Error![]u8 {
    var visible = try project(allocator, descriptors, .model, null);
    defer visible.deinit();
    return render(allocator, visible.items);
}

const Access = struct { io: Io, grant: Grant };
const Candidate = struct { entry: *const registry.Descriptor, units: []const u16 };

fn project(allocator: Allocator, descriptors: []const registry.Descriptor, audience: Audience, access: ?Access) Error!Entries {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const candidates = try temporary.alloc(Candidate, descriptors.len);
    var count: usize = 0;
    for (descriptors) |*descriptor| {
        if (access) |scope| try scope.io.checkCancel();
        if (audience == .model and !descriptor.model_invocable) continue;
        const units = std.unicode.wtf8ToWtf16LeAlloc(temporary, descriptor.name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidWtf8 => return error.InvalidDescriptor,
        };
        candidates[count] = .{ .entry = descriptor, .units = units };
        count += 1;
    }
    std.mem.sort(Candidate, candidates[0..count], {}, nameLessThan);

    var entries: std.ArrayList(Entry) = .empty;
    for (candidates[0..count]) |candidate| {
        const descriptor = candidate.entry;
        if (access) |scope| {
            try scope.io.checkCancel();
            if (!try scope.grant.allows(scope.grant.context, temporary, scope.io, audience, descriptor.name)) continue;
        }
        const value = registry.descriptor.field(descriptor.value, "description") orelse return error.InvalidDescriptor;
        if (value != .string or !std.unicode.wtf8ValidateSlice(value.string)) return error.InvalidDescriptor;
        try entries.append(owned, .{ .name = try owned.dupe(u8, descriptor.name), .description = try owned.dupe(u8, value.string) });
    }
    if (access) |scope| try scope.io.checkCancel();
    return .{ .arena = arena, .items = entries.items };
}

fn nameLessThan(_: void, left: Candidate, right: Candidate) bool {
    const length = @min(left.units.len, right.units.len);
    for (left.units[0..length], right.units[0..length]) |a, b| {
        if (a != b) return std.mem.littleToNative(u16, a) < std.mem.littleToNative(u16, b);
    }
    return left.units.len < right.units.len;
}

fn render(allocator: Allocator, entries: []const Entry) Error![]u8 {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    try output.appendSlice(allocator, "<available_skills>\n");
    for (entries) |entry| {
        try output.appendSlice(allocator, "  <skill>\n    <name>");
        try escape(allocator, &output, entry.name);
        try output.appendSlice(allocator, "</name>\n    <description>");
        try escape(allocator, &output, entry.description);
        try output.appendSlice(allocator, "</description>\n  </skill>\n");
    }
    try output.appendSlice(allocator, "</available_skills>");
    return output.toOwnedSlice(allocator);
}

fn escape(allocator: Allocator, output: *std.ArrayList(u8), text: []const u8) Error!void {
    var characters = (std.unicode.Wtf8View.initUnchecked(text)).iterator();
    while (characters.nextCodepointSlice()) |bytes| {
        const point = std.unicode.wtf8Decode(bytes) catch return error.InvalidDescriptor;
        const escaped = switch (point) {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            else => if (xmlCharacter(point)) bytes else "\u{fffd}",
        };
        try output.appendSlice(allocator, escaped);
    }
}

fn xmlCharacter(point: u21) bool {
    if (point < 0x20) return point == '\t' or point == '\n' or point == '\r';
    return !(point >= 0xd800 and point <= 0xdfff) and !(point >= 0xfdd0 and point <= 0xfdef) and (point & 0xffff) < 0xfffe;
}

test {
    _ = @import("disclosure_conformance.zig");
}
