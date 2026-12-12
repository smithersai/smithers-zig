//! Detached closure validation and the pinned Effect snapshot JSON codec.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const bounded = @import("../bounded_json.zig");
const crypto = @import("../crypto.zig");
const descriptor = @import("descriptor.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Link = struct { start: u32, end: u32, target: []const u8 };
pub const Module = struct { path: []const u8, bytes: []const u8, source: []const u8, links: []const Link = &.{} };
pub const Closure = struct { descriptor: Json, entry: []const u8, entry_bytes: []const u8, modules: []const Module };

pub const Validator = struct {
    context: ?*anyopaque,
    /// Recompute the expected compilation and all static links over the supplied
    /// immutable closure, using host-authorized inspection only.
    verify: *const fn (?*anyopaque, Allocator, Io, descriptor.Descriptor, []const u8, []const Module) anyerror!void,
};

pub const Limits = struct {
    index_bytes: usize = 4096,
    manifest_bytes: usize = 16 * 1024 * 1024,
    path_bytes: usize = 4096,
    module_bytes: usize = 4 * 1024 * 1024,
    closure_bytes: usize = 64 * 1024 * 1024,
    modules: usize = 4096,
    links: usize = 50_000,
};

pub const Verified = struct {
    descriptor: descriptor.Descriptor,
    execution: [64]u8,
    entry: []const u8,
    entry_index: usize,
    modules: []const Module,
    digests: []const artifact.Digest,
};

pub fn detach(allocator: Allocator, io: Io, digest: crypto.Digest, closure: Closure, limits: Limits) anyerror!Verified {
    if (closure.entry_bytes.len > limits.module_bytes or closure.modules.len > limits.modules) return error.SnapshotLimit;
    const owned = try descriptor.Descriptor.admit(allocator, closure.descriptor);
    const wire = try descriptor.Descriptor.decodeWire(allocator, owned.value);
    const entry = try allocator.dupe(u8, try pathLabel(closure.entry, limits));
    const entry_bytes = try allocator.dupe(u8, closure.entry_bytes);
    const modules = try allocator.alloc(Module, closure.modules.len);
    var budget: Budget = .{};
    for (closure.modules, modules) |source, *output| {
        try io.checkCancel();
        try budget.add(source, limits);
        _ = try pathLabel(source.path, limits);
        const links = try allocator.alloc(Link, source.links.len);
        for (source.links, links) |link, *detached| {
            detached.* = .{ .start = link.start, .end = link.end, .target = try allocator.dupe(u8, try pathLabel(link.target, limits)) };
        }
        output.* = .{
            .path = try allocator.dupe(u8, source.path),
            .bytes = try allocator.dupe(u8, source.bytes),
            .source = try allocator.dupe(u8, source.source),
            .links = links,
        };
    }
    const measured = wire.content_digest orelse return error.UnmeasuredExecutable;
    if (!std.mem.eql(u8, &measured, &try digest.digest(entry_bytes))) return error.EntryDigestChanged;
    return verify(allocator, io, digest, wire, entry, modules, limits);
}

pub fn encode(allocator: Allocator, verified: Verified, lockfiles: [64]u8, limits: Limits) anyerror![]u8 {
    var module_map: std.json.ObjectMap = .empty;
    var compiled: std.json.ObjectMap = .empty;
    for (verified.modules, verified.digests) |module, digest| {
        try module_map.put(allocator, module.path, .{ .string = try allocator.dupe(u8, &digest.text()) });
        var links = try std.json.Array.initCapacity(allocator, module.links.len);
        for (module.links) |link| {
            var fields: std.json.ObjectMap = .empty;
            try fields.put(allocator, "start", .{ .integer = link.start });
            try fields.put(allocator, "end", .{ .integer = link.end });
            try fields.put(allocator, "target", .{ .string = link.target });
            links.appendAssumeCapacity(.{ .object = fields });
        }
        var compiler: std.json.ObjectMap = .empty;
        try compiler.put(allocator, "source", .{ .string = module.source });
        try compiler.put(allocator, "links", .{ .array = links });
        try compiled.put(allocator, module.path, .{ .object = compiler });
    }
    const execution = verified.execution;
    var fields: std.json.ObjectMap = .empty;
    try fields.put(allocator, "executionDigest", .{ .string = &execution });
    try fields.put(allocator, "entry", .{ .string = verified.entry });
    try fields.put(allocator, "descriptor", try orderedDescriptor(allocator, verified.descriptor));
    try fields.put(allocator, "modules", .{ .object = module_map });
    try fields.put(allocator, "lockfileDigest", .{ .string = &lockfiles });
    try fields.put(allocator, "compiled", .{ .object = compiled });

    var detached = try bounded.admitStrict(allocator, .{ .object = fields }, .{
        .max_bytes = limits.manifest_bytes,
        .max_depth = 64,
        .max_nodes = 400_000,
        .max_members = 300_000,
        .max_key_bytes = limits.path_bytes,
        .max_string_bytes = limits.manifest_bytes,
    }, .{});
    defer detached.deinit();
    if (detached != .ok) return error.SnapshotLimit;
    const bytes = try allocator.alloc(u8, detached.ok.bytes);
    var writer: Io.Writer = .fixed(bytes);
    try bounded.writeAdmitted(&writer, detached.ok.value);
    if (writer.end != bytes.len) return error.InvalidSnapshotManifest;
    return bytes;
}

fn orderedDescriptor(allocator: Allocator, value: descriptor.Descriptor) Allocator.Error!Json {
    const declaration = value.value;
    if (value.body_kind != .Module) return declaration;
    const body = declaration.object.get("body").?.object;
    if (!body.contains("prompt")) return declaration;
    // The pinned generated codec writes prompt immediately before contentDigest.
    var fields: std.json.ObjectMap = .empty;
    for ([_][]const u8{ "_tag", "path", "prompt", "contentDigest", "imports", "hostImports" }) |key| {
        if (body.get(key)) |field| try fields.put(allocator, key, field);
    }
    var result = try declaration.object.clone(allocator);
    result.getPtr("body").?.* = .{ .object = fields };
    return .{ .object = result };
}

pub fn readRetained(
    allocator: Allocator,
    store: artifact.Store,
    runtime: artifact.Runtime,
    digest: crypto.Digest,
    execution: [64]u8,
    lockfiles: [64]u8,
    manifest: artifact.Digest,
    limits: Limits,
) anyerror!Verified {
    const raw = try readArtifact(allocator, store, runtime, manifest, limits.manifest_bytes);
    const json = try parse(allocator, raw);
    const wire = try descriptor.Descriptor.decodeWire(allocator, try member(json, "descriptor", .object));
    _ = try member(json, "entry", .string);
    const execution_text = (try member(json, "executionDigest", .string)).string;
    const actual = (try wire.executionDigest(allocator, digest)) orelse return error.DescriptorIdentityChanged;
    if (!std.mem.eql(u8, &execution, execution_text) or !std.mem.eql(u8, &execution, &actual)) return error.DescriptorIdentityChanged;
    const dependencies = (try member(json, "lockfileDigest", .string)).string;
    if (try descriptor.lockfileIdentity(wire.value)) |locked| {
        if (!std.mem.eql(u8, &locked.digest, dependencies)) return error.InvalidSnapshotManifest;
    }
    if (!std.mem.eql(u8, &lockfiles, dependencies)) return error.LockfilesChanged;
    return loadVerified(allocator, store, runtime, digest, execution, wire, json, limits) catch |err| switch (err) {
        error.IncompleteClosure => error.InvalidSnapshotManifest,
        else => err,
    };
}

/// Load and bind the closure of an already authenticated manifest. The
/// caller must check the manifest's lockfile binding before entering here.
/// Returned data borrows the caller's arena and verified JSON.
pub fn loadVerified(
    allocator: Allocator,
    store: artifact.Store,
    runtime: artifact.Runtime,
    digest: crypto.Digest,
    execution: [64]u8,
    wire: descriptor.Descriptor,
    json: Json,
    limits: Limits,
) anyerror!Verified {
    const entry = (try member(json, "entry", .string)).string;
    const names = (try member(json, "modules", .object)).object;
    const compiled = (try member(json, "compiled", .object)).object;
    if (names.count() > limits.modules or compiled.count() > limits.modules) return error.SnapshotLimit;
    try @import("execution_snapshot_schema.zig").validateCompiled(.{ .object = compiled });
    for (names.keys(), names.values()) |name, stored| {
        _ = try pathLabel(name, limits);
        if (stored != .string) return error.InvalidSnapshotManifest;
        _ = try artifact.Digest.parse(stored.string);
        if (!compiled.contains(name)) return error.IncompleteClosure;
    }
    const retained = try allocator.alloc(Module, names.count());
    var budget: Budget = .{};
    for (names.keys(), names.values(), retained) |name, address, *module| {
        try runtime.io.checkCancel();
        const compiled_file = compiled.get(name) orelse return error.InvalidSnapshotManifest;
        const source = (try member(compiled_file, "source", .string)).string;
        const spans = (try member(compiled_file, "links", .array)).array.items;
        if (source.len > limits.module_bytes or spans.len > limits.links - budget.links) return error.SnapshotLimit;
        const links = try allocator.alloc(Link, spans.len);
        for (spans, links) |span, *link| {
            link.* = .{
                .start = try offset(span.object.get("start") orelse return error.InvalidSnapshotManifest),
                .end = try offset(span.object.get("end") orelse return error.InvalidSnapshotManifest),
                .target = try pathLabel((try member(span, "target", .string)).string, limits),
            };
        }
        const blob = try artifact.Digest.parse(address.string);
        const bytes = try readArtifact(allocator, store, runtime, blob, @min(limits.module_bytes, limits.closure_bytes - budget.bytes));
        module.* = .{ .path = name, .bytes = bytes, .source = source, .links = links };
        try budget.add(module.*, limits);
    }
    const verified = try verify(allocator, runtime.io, digest, wire, entry, retained, limits);
    if (!std.mem.eql(u8, &verified.execution, &execution)) return error.DescriptorIdentityChanged;
    return verified;
}

fn verify(allocator: Allocator, io: Io, digest: crypto.Digest, wire: descriptor.Descriptor, entry: []const u8, modules: []const Module, limits: Limits) anyerror!Verified {
    _ = try pathLabel(entry, limits);
    if (!std.fs.path.isAbsolutePosix(entry)) return error.InvalidClosurePath;
    const execution = (try wire.executionDigest(allocator, digest)) orelse return error.UnmeasuredExecutable;
    const measured = wire.content_digest orelse return error.UnmeasuredExecutable;
    var names: std.StringHashMapUnmanaged(usize) = .empty;
    const digests = try allocator.alloc(artifact.Digest, modules.len);
    for (modules, digests, 0..) |module, *address, pos| {
        try io.checkCancel();
        if (!std.fs.path.isAbsolutePosix(module.path)) return error.InvalidClosurePath;
        const node = try names.getOrPut(allocator, module.path);
        if (node.found_existing) return error.DuplicateClosurePath;
        node.value_ptr.* = pos;
        address.* = .{ .bytes = try digest.hash(module.bytes) };
        if (wire.body_kind == .Markdown and module.links.len != 0) return error.CompilationChanged;
        const compiled_units = std.unicode.calcUtf16LeLen(module.source) catch return error.CompilationChanged;
        for (module.links) |link| {
            if (link.start >= link.end or link.end > compiled_units or
                !std.fs.path.isAbsolutePosix(link.target)) return error.CompilationChanged;
        }
    }
    for (modules) |module| {
        for (module.links) |link| if (!names.contains(link.target)) return error.CompilationChanged;
    }
    const start = names.get(entry) orelse return error.EntryDigestChanged;
    if (!std.mem.eql(u8, &measured, &digests[start].text())) return error.EntryDigestChanged;
    if (wire.body_kind == .Module) {
        const body = wire.value.object.get("body").?.object;
        var checked = try std.DynamicBitSetUnmanaged.initEmpty(allocator, modules.len);
        checked.set(start);
        if (body.get("imports")) |imports| for (imports.array.items) |dependency| {
            const expected = dependency.object.get("contentDigest") orelse continue;
            const dirname = std.fs.path.dirnamePosix(entry) orelse return error.InvalidClosurePath;
            const path = try std.fs.path.resolveAllocPosix(allocator, &.{ dirname, dependency.object.get("path").?.string });
            const pos = names.get(path) orelse return error.HelperDigestChanged;
            if (checked.isSet(pos) or !std.mem.eql(u8, expected.string, &digests[pos].text())) return error.HelperDigestChanged;
            checked.set(pos);
        };
        if (checked.count() != modules.len) return error.InvalidClosureSize;
    }
    return .{ .descriptor = wire, .entry = entry, .entry_index = start, .execution = execution, .modules = modules, .digests = digests };
}

pub fn parse(allocator: Allocator, bytes: []const u8) anyerror!Json {
    const wire = if (std.mem.startsWith(u8, bytes, "\xef\xbb\xbf")) bytes[3..] else bytes;
    var scanner = std.json.Scanner.initCompleteInput(allocator, wire);
    defer scanner.deinit();
    var depth: usize = 0;
    for (0..400_000) |_| {
        switch (try scanner.next()) {
            .end_of_document => return std.json.parseFromSliceLeaky(Json, allocator, wire, .{ .duplicate_field_behavior = .use_last }),
            .array_begin, .object_begin => {
                depth += 1;
                if (depth > 64) return error.SnapshotLimit;
            },
            .array_end, .object_end => depth -= 1,
            else => {},
        }
    }
    return error.SnapshotLimit;
}

fn member(object: Json, key: []const u8, tag: std.meta.Tag(Json)) error{InvalidSnapshotManifest}!Json {
    const field = descriptor.field(object, key) orelse return error.InvalidSnapshotManifest;
    if (std.meta.activeTag(field) != tag) return error.InvalidSnapshotManifest;
    return field;
}

fn offset(value: Json) error{InvalidSnapshotManifest}!u32 {
    return switch (value) {
        .integer => std.math.cast(u32, value.integer) orelse error.InvalidSnapshotManifest,
        .float => if (value.float >= 0 and value.float <= std.math.maxInt(u32) and @trunc(value.float) == value.float)
            @intFromFloat(value.float)
        else
            error.InvalidSnapshotManifest,
        else => error.InvalidSnapshotManifest,
    };
}

fn readArtifact(allocator: Allocator, store: artifact.Store, runtime: artifact.Runtime, address: artifact.Digest, limit: usize) anyerror![]const u8 {
    return switch (try store.getAddress(runtime, allocator, address)) {
        .missing => error.ArtifactMissing,
        .corruption => error.ArtifactCorruption,
        .found => |bytes| if (bytes.len <= limit) bytes else error.SnapshotLimit,
    };
}

fn pathLabel(path: []const u8, limits: Limits) error{InvalidClosurePath}![]const u8 {
    if (path.len == 0 or path.len > limits.path_bytes or std.mem.findScalar(u8, path, 0) != null or
        !std.unicode.utf8ValidateSlice(path)) return error.InvalidClosurePath;
    return path;
}

const Budget = struct {
    bytes: usize = 0,
    links: usize = 0,

    fn add(budget: *Budget, module: Module, limits: Limits) error{SnapshotLimit}!void {
        if (module.bytes.len > limits.module_bytes or module.source.len > limits.module_bytes or
            module.links.len > limits.links - budget.links) return error.SnapshotLimit;
        if (module.bytes.len > limits.closure_bytes - budget.bytes) return error.SnapshotLimit;
        budget.bytes += module.bytes.len;
        if (module.source.len > limits.closure_bytes - budget.bytes) return error.SnapshotLimit;
        budget.bytes += module.source.len;
        budget.links += module.links.len;
    }
};
