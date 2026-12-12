//! StepKey content identity over settled value inputs and measured file boundaries.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const nfc = @import("../unicode_nfc.zig");
const file_set = @import("file_set.zig");
const identity = @import("identity.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");
const memoization = @import("digest_memo.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const KeyMaterialError = error{ InvalidEnvironment, MissingDependency, NonContentMaterial };
pub const Error = KeyMaterialError || memoization.Error;
pub const DigestMemo = memoization.DigestMemo;

pub const Results = struct {
    context: ?*const anyopaque,
    find: *const fn (?*const anyopaque, []const u8) Lookup,

    pub const Lookup = union(enum) { absent, settled: ?Json };
};

pub const EnvironmentIdentity = struct {
    layers: []const []const u8 = &.{},
    capabilities: []const Capability = &.{},
    scope: Scope,

    pub const Capability = struct { name: []const u8, patterns: []const []const u8 };
    pub const Scope = union(enum) { declared, undeclared: []const u8 };
};

pub const Hermetic = struct {
    read_set: []const Read = &.{},
    write_set: []const file_set.Entry = &.{},
    removes: ?[]const []const u8 = null,
    boundary_mode: file_set.BoundaryMode,

    pub const Read = struct { path: []const u8, digest: []const u8 };
};

pub const Options = struct {
    draft: model.NodeDraft,
    results: Results,
    hermetic: Hermetic,
    environment: ?EnvironmentIdentity = null,
    digest_memo: ?*DigestMemo = null,
};

pub fn derive(allocator: Allocator, digest: crypto.Digest, options: Options) Error!keys.StoredKey {
    const material = options.draft.material;
    if (material.kind != .sealed) return error.NonContentMaterial;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const environment: ?Json = if (options.environment) |value| try normalizeEnvironment(arena, value) else null;
    var inputs: std.json.ObjectMap = .empty;
    for (material.inputs, 0..) |input, index| {
        const value = switch (input) {
            .literal => |literal| try identity.literalIdentity(arena, literal),
            .pending => try identity.referenceIdentity(arena, input, "ordering-only"),
            .ref => |ref| blk: {
                const settled = switch (options.results.find(options.results.context, ref.from)) {
                    .absent => return error.MissingDependency,
                    .settled => |value| value,
                };
                const projected = if (settled) |value| identity.project(value, ref.path) else null;
                const key = if (options.digest_memo) |memo| memoized: {
                    var compute: ProjectedDigest = .{ .allocator = allocator, .digest = digest, .value = projected };
                    break :memoized try memo.digest(ref.from, ref.path, .{ .context = &compute, .run = ProjectedDigest.run });
                } else try valueDigest(allocator, digest, projected);
                break :blk try identity.referenceIdentity(arena, input, try arena.dupe(u8, &key.text()));
            },
        };
        try inputs.put(arena, try std.fmt.allocPrint(arena, "{d}", .{index}), value);
    }
    const capabilities = try wire.object(arena, &.{
        .{ .name = "declared", .value = try wire.strings(arena, try normalizeSet(arena, material.capabilities)) },
    });
    var document = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("content") },
        .{ .name = "body", .value = try identity.materialBody(arena, options.draft) },
        .{ .name = "inputs", .value = .{ .object = inputs } },
        .{ .name = "layers", .value = try wire.strings(arena, try normalizeSet(arena, material.layers)) },
        .{ .name = "capabilities", .value = capabilities },
        .{ .name = "hermetic", .value = try normalizeHermetic(arena, options.hermetic) },
    });
    if (environment) |value| try document.object.put(arena, "environment", value);
    return keys.deriveKey(allocator, digest, document);
}

const ProjectedDigest = struct {
    allocator: Allocator,
    digest: crypto.Digest,
    value: ?Json,

    fn run(context: ?*anyopaque, _: std.Io) memoization.Error!keys.StoredKey {
        const compute: *const ProjectedDigest = @ptrCast(@alignCast(context.?));
        return valueDigest(compute.allocator, compute.digest, compute.value);
    }
};

pub fn environmentIdentity(allocator: Allocator, digest: crypto.Digest, environment: ?EnvironmentIdentity) Error!keys.StoredKey {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const document = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("execution-environment/v1") },
        .{ .name = "environment", .value = if (environment) |value| try normalizeEnvironment(arena, value) else .null },
    });
    return keys.deriveKey(allocator, digest, document);
}

fn valueDigest(allocator: Allocator, digest: crypto.Digest, projected: ?Json) keys.KeyDerivationError!keys.StoredKey {
    var fields: std.json.ObjectMap = .empty;
    defer fields.deinit(allocator);
    try fields.put(allocator, "kind", wire.str("input-value"));
    if (projected) |value| try fields.put(allocator, "value", value);
    return keys.deriveKey(allocator, digest, .{ .object = fields });
}

fn normalizeEnvironment(arena: Allocator, environment: EnvironmentIdentity) Error!Json {
    const declared = environment.scope == .declared;
    if (!declared) {
        const scope = environment.scope.undeclared;
        if (scope.len == 0 or !std.unicode.utf8ValidateSlice(scope)) return error.InvalidEnvironment;
    }
    const layers = try wire.array(arena, environment.layers.len);
    for (layers.array.items, environment.layers) |*layer, raw| {
        layer.* = wire.str(nfc.normalize(arena, raw) catch |err| switch (err) {
            error.InvalidText => return error.InvalidEnvironment,
            error.OutOfMemory => return error.OutOfMemory,
        });
    }
    var groups: std.json.ObjectMap = .empty;
    for (environment.capabilities) |group| {
        if (!std.unicode.utf8ValidateSlice(group.name)) return error.InvalidEnvironment;
        const entry = try groups.getOrPut(arena, group.name);
        if (entry.found_existing) return error.InvalidEnvironment;
        const patterns = normalizeSet(arena, group.patterns) catch |err| switch (err) {
            error.CanonicalizationFailed => return error.InvalidEnvironment,
            error.OutOfMemory => return error.OutOfMemory,
        };
        entry.value_ptr.* = try wire.strings(arena, patterns);
    }
    var body = try wire.object(arena, &.{
        .{ .name = "declared", .value = .{ .bool = declared } },
        .{ .name = "layers", .value = layers },
        .{ .name = "capabilities", .value = .{ .object = groups } },
    });
    if (!declared) try body.object.put(arena, "runScope", wire.str(environment.scope.undeclared));
    return body;
}

const NormalizationError = Allocator.Error || error{CanonicalizationFailed};

fn normalized(arena: Allocator, text: []const u8) NormalizationError![]const u8 {
    return nfc.normalize(arena, text) catch |err| switch (err) {
        error.InvalidText => error.CanonicalizationFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
}

pub fn normalizeSet(arena: Allocator, items: []const []const u8) NormalizationError![]const []const u8 {
    const texts = try arena.alloc([]const u8, items.len);
    for (items, texts) |item, *text| text.* = try normalized(arena, item);
    std.mem.sortUnstable([]const u8, texts, {}, textLessThan);
    var count: usize = 0;
    for (texts) |text| {
        if (count != 0 and std.mem.eql(u8, text, texts[count - 1])) continue;
        texts[count] = text;
        count += 1;
    }
    return texts[0..count];
}

fn textLessThan(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}

fn readLessThan(_: void, left: Hermetic.Read, right: Hermetic.Read) bool {
    if (std.mem.eql(u8, left.path, right.path)) return canonical.utf16LessThan(left.digest, right.digest);
    return canonical.utf16LessThan(left.path, right.path);
}

const Write = struct {
    sort_key: []const u8,
    entry: file_set.Entry,

    fn lessThan(_: void, left: Write, right: Write) bool {
        return canonical.utf16LessThan(left.sort_key, right.sort_key);
    }
};

fn normalizeHermetic(arena: Allocator, hermetic: Hermetic) NormalizationError!Json {
    const reads = try arena.alloc(Hermetic.Read, hermetic.read_set.len);
    for (hermetic.read_set, reads) |input, *read| {
        if (!std.unicode.utf8ValidateSlice(input.digest)) return error.CanonicalizationFailed;
        read.* = .{ .path = try normalized(arena, input.path), .digest = input.digest };
    }
    std.mem.sortUnstable(Hermetic.Read, reads, {}, readLessThan);
    var read_set = try wire.array(arena, reads.len);
    var used: usize = 0;
    for (reads, 0..) |read, index| {
        if (index != 0 and std.mem.eql(u8, read.path, reads[index - 1].path) and
            std.mem.eql(u8, read.digest, reads[index - 1].digest)) continue;
        read_set.array.items[used] = try wire.object(arena, &.{
            .{ .name = "path", .value = wire.str(read.path) },
            .{ .name = "digest", .value = wire.str(read.digest) },
        });
        used += 1;
    }
    read_set.array.items.len = used;
    const writes = try arena.alloc(Write, hermetic.write_set.len);
    for (hermetic.write_set, writes) |entry, *write| write.* = try normalizeWrite(arena, entry);
    std.mem.sortUnstable(Write, writes, {}, Write.lessThan);
    var write_set = try wire.array(arena, writes.len);
    used = 0;
    for (writes, 0..) |write, index| {
        if (index != 0 and std.mem.eql(u8, write.sort_key, writes[index - 1].sort_key)) continue;
        write_set.array.items[used] = try wire.entryValue(arena, write.entry);
        used += 1;
    }
    write_set.array.items.len = used;
    var result = try wire.object(arena, &.{
        .{ .name = "readSet", .value = read_set },
        .{ .name = "writeSet", .value = write_set },
        .{ .name = "boundaryMode", .value = wire.str(@tagName(hermetic.boundary_mode)) },
    });
    if (hermetic.removes) |removes| {
        try result.object.put(arena, "removes", try wire.strings(arena, try normalizeSet(arena, removes)));
    }
    return result;
}

fn normalizeWrite(arena: Allocator, entry: file_set.Entry) NormalizationError!Write {
    const value: file_set.Entry = switch (entry) {
        .path => |path| .{ .path = try normalized(arena, path) },
        .tree_artifact => |path| .{ .tree_artifact = try normalized(arena, path) },
        .glob => |glob| .{ .glob = .{
            .include = try normalizeSet(arena, glob.include),
            .exclude = if (glob.exclude) |exclude| try normalizeSet(arena, exclude) else null,
        } },
    };
    const sort_key = switch (value) {
        .path => |path| try std.json.Stringify.valueAlloc(arena, .{ "Path", path }, .{}),
        .tree_artifact => |path| try std.json.Stringify.valueAlloc(arena, .{ "TreeArtifact", path }, .{}),
        .glob => |glob| try std.json.Stringify.valueAlloc(arena, .{ "Glob", glob.include, glob.exclude }, .{}),
    };
    return .{ .sort_key = sort_key, .entry = value };
}

test "dispatch content and environment match pinned StepKey and Effect 4.1.1" {
    const allocator = std.testing.allocator;
    const literal = try std.json.parseFromSlice(Json, allocator, "{\"digest\":\"looks-like-a-reference\"}", .{});
    defer literal.deinit();
    const first = try std.json.parseFromSlice(Json, allocator, "{\"rows\":[null,7],\"noise\":1}", .{});
    defer first.deinit();
    const changed = try std.json.parseFromSlice(Json, allocator, "{\"rows\":[null,10],\"noise\":99}", .{});
    defer changed.deinit();
    const missing = try std.json.parseFromSlice(Json, allocator, "{\"rows\":[]}", .{});
    defer missing.deinit();
    const Harness = struct {
        value: Json,
        name: []const u8 = "source",

        fn find(ptr: ?*const anyopaque, id: []const u8) Results.Lookup {
            const self: *const @This() = @ptrCast(@alignCast(ptr.?));
            return if (std.mem.eql(u8, id, self.name)) .{ .settled = self.value } else .absent;
        }
    };
    var harness: Harness = .{ .value = first.value };
    var inputs: [4]model.InputRef = .{
        .{ .literal = literal.value },
        .{ .literal = null },
        .{ .ref = .{ .from = "source", .path = &.{ "rows", "0" } } },
        .{ .pending = "unrecorded" },
    };
    const environment: EnvironmentIdentity = .{
        .scope = .declared,
        .layers = &.{ "z", "e\u{0301}", "z" },
        .capabilities = &.{
            .{ .name = "fs", .patterns = &.{ "🚀", "\u{e000}", "e\u{0301}", "é" } },
            .{ .name = "model", .patterns = &.{ "b", "a" } },
        },
    };
    var options: Options = .{
        .draft = .{
            .id = "observe",
            .material = .{
                .body = wire.str("observe"),
                .inputs = &inputs,
                .layers = &.{ "z", "é", "e\u{0301}", "a" },
                .capabilities = &.{ "b", "a", "a" },
            },
        },
        .results = .{ .context = &harness, .find = Harness.find },
        .environment = environment,
        .hermetic = .{
            .read_set = &.{
                .{ .path = "e\u{0301}/input", .digest = "2" },
                .{ .path = "é/input", .digest = "1" },
                .{ .path = "é/input", .digest = "2" },
            },
            .write_set = &.{
                .{ .path = "é/out" },
                .{ .tree_artifact = "e\u{0301}/tree" },
                .{ .glob = .{ .include = &.{ "z", "é", "e\u{0301}" } } },
                .{ .glob = .{ .include = &.{ "é", "z" }, .exclude = &.{} } },
                .{ .path = "e\u{0301}/out" },
            },
            .removes = &.{ "e\u{0301}/old", "é/old" },
            .boundary_mode = .expected,
        },
    };

    const first_key = try derive(allocator, .standard, options);
    try std.testing.expectEqualStrings("key1_88c8b8ffc5f321c1c46fd30f49956f8a5ee9714ac6858e1bb2185b6388ba46b7", &first_key.text());
    const Count = struct {
        fn sha256(context: ?*anyopaque, bytes: []const u8) crypto.DigestError![32]u8 {
            const calls: *usize = @ptrCast(@alignCast(context.?));
            calls.* += 1;
            return crypto.Digest.standard.hash(bytes);
        }
    };
    var calls: usize = 0;
    var counting = crypto.Digest.standard;
    counting.context = &calls;
    counting.sha256_fn = Count.sha256;
    var memo = DigestMemo.init(allocator, std.testing.io);
    defer memo.deinit();
    options.digest_memo = &memo;
    try std.testing.expectEqual(first_key, try derive(allocator, counting, options));
    try std.testing.expectEqual(first_key, try derive(allocator, counting, options));
    try std.testing.expectEqual(@as(usize, 3), calls);
    options.digest_memo = null;
    harness.value = changed.value;
    harness.name = "renamed";
    inputs[2].ref.from = "renamed";
    inputs[3].pending = "changed-barrier";
    options.draft.id = "renamed-consumer";
    try std.testing.expectEqual(first_key, try derive(allocator, .standard, options));
    harness.value = missing.value;
    const missing_key = try derive(allocator, .standard, options);
    try std.testing.expectEqualStrings("key1_ae0d17bbff5686392c5412bab932c3120b8cdae54d6a18d0437da2b3e2d1dc36", &missing_key.text());
    inputs[2].ref.from = "unknown";
    try std.testing.expectError(error.MissingDependency, derive(allocator, .standard, options));
    options.draft.material.kind = .irreversible;
    try std.testing.expectError(error.NonContentMaterial, derive(allocator, .standard, options));

    var scoped = environment;
    scoped.scope = .{ .undeclared = "run-a" };
    const scoped_key = try environmentIdentity(allocator, .standard, scoped);
    const declared_key = try environmentIdentity(allocator, .standard, environment);
    const omitted_key = try environmentIdentity(allocator, .standard, null);
    try std.testing.expectEqualStrings("key1_df43dcf188fb6bbc098565ae5cc6b21f9fa95da5b0d1985d164d10bfae959cbb", &scoped_key.text());
    try std.testing.expectEqualStrings("key1_8782c965a4f89a4f36bbbd134189cd8fc60d07eae040639db4e1ecec61429824", &declared_key.text());
    try std.testing.expectEqualStrings("key1_1ce04168fda0295a289c4d6f139e4275dc12c98aecd8ec24ec7fb25e7333aa63", &omitted_key.text());
    scoped.scope = .{ .undeclared = "" };
    try std.testing.expectError(error.InvalidEnvironment, environmentIdentity(allocator, .standard, scoped));
}

test "dispatch material validates strings before sorting and propagates digest failure" {
    const Harness = struct {
        fn unused(_: ?*const anyopaque, _: []const u8) Results.Lookup {
            return .absent;
        }

        fn fail(_: ?*anyopaque, _: []const u8) crypto.DigestError![32]u8 {
            return error.DigestFailed;
        }
    };
    const allocator = std.testing.allocator;
    var options: Options = .{
        .draft = .{ .id = "a", .material = .{ .body = .null } },
        .hermetic = .{ .boundary_mode = .hard },
        .results = .{ .context = null, .find = Harness.unused },
    };
    var digester = crypto.Digest.standard;
    digester.sha256_fn = Harness.fail;
    try std.testing.expectError(error.DigestFailed, derive(allocator, digester, options));
    options.environment = .{ .scope = .declared, .layers = &.{"\xff"} };
    try std.testing.expectError(error.InvalidEnvironment, derive(allocator, .standard, options));
    options.environment = null;
    options.hermetic.read_set = &.{.{ .path = "x", .digest = "\xff" }};
    try std.testing.expectError(error.CanonicalizationFailed, derive(allocator, .standard, options));
}
