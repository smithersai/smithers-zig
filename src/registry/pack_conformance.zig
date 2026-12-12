const std = @import("std");
const builtin = @import("builtin");
const registry = @import("../registry.zig");
const discovery = @import("discovery.zig");
const markdown = @import("markdown.zig");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const crypto = @import("../crypto.zig");
const file_service = @import("module_resolver_files.zig");
const scoped = @import("module_projector_files.zig");
const pack = @import("pack.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const local_manifest: pack.Manifest = .{ .name = "acme/review", .version = "1.2.0", .flows = &.{"flows"} };

const Fixture = struct {
    text: ?[]const u8 = null,
    reads: usize = 0,
    roots: usize = 0,
    probes: usize = 0,
    scans: usize = 0,
    denied_root: bool = false,
    deny_after_scan: bool = false,
    escaped_descriptor: bool = false,
    module_import: ?[]const u8 = null,

    fn access(self: *Fixture) pack.Access {
        return .{ .context = self, .root = root, .read_manifest = read, .source = source };
    }

    fn root(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, actual: []const u8) file_service.Error!void {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.roots += 1;
        if (self.denied_root or (self.deny_after_scan and self.scans > 0) or actual[0] != '/') return error.PermissionDenied;
    }

    fn read(context: ?*anyopaque, alloc: std.mem.Allocator, _: std.Io, actual: []const u8, maximum: usize) file_service.Error!?[]u8 {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.reads += 1;
        if (!std.mem.eql(u8, actual, "/pack")) return error.PermissionDenied;
        const text = self.text orelse return null;
        if (text.len > maximum) return error.ModuleFileTooLarge;
        return try alloc.dupe(u8, text);
    }

    fn source(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, relative: []const u8) file_service.Error!file_service.Kind {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.probes += 1;
        if (std.mem.eql(u8, relative, "outside")) return error.UnsafeModulePath;
        if (std.mem.eql(u8, relative, "pending")) return .missing;
        return .directory;
    }

    fn scan(context: ?*anyopaque, alloc: std.mem.Allocator, host_io: std.Io, input: registry.Source) registry.DiscoveryError!registry.SourceScan {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.scans += 1;
        if (input.confinement_root == null or input.undeclared_capabilities != .none or input.naming != .path or input.skills_only)
            return error.ReadFailed;
        const destination = if (self.escaped_descriptor) "/outside" else input.root;
        var entry = try fixtureDescriptor(alloc, host_io, input, destination);
        if (self.module_import) |path| {
            const body = &entry.object.getPtr("body").?.object;
            try body.put(alloc, "_tag", .{ .string = "Module" });
            var pin: std.json.ObjectMap = .empty;
            try pin.put(alloc, "path", .{ .string = path });
            try pin.put(alloc, "contentDigest", .{ .string = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" });
            var imports: std.json.Array = .init(alloc);
            try imports.append(.{ .object = pin });
            try body.put(alloc, "imports", .{ .array = imports });
        }
        return .{ .entries = try alloc.dupe(std.json.Value, &.{entry}) };
    }
};

fn fixtureDescriptor(alloc: std.mem.Allocator, host_io: std.Io, input: registry.Source, target: []const u8) registry.DiscoveryError!std.json.Value {
    const location = try std.fmt.allocPrint(alloc, "{s}/review/flow.mdx", .{target});
    const directory = std.fs.path.dirnamePosix(location).?;
    const text = "---\n{\"description\":\"Fixture\",\"capabilities\":[]}\n---\nReview.\n";
    var projector: markdown.Projector = .{ .frontmatter = markdown.local_frontmatter };
    const port = projector.service();
    const found = try port.project(port.context, alloc, host_io, discovery.Entry{
        .filename = "flow.mdx",
        .path = location,
        .directory = directory,
        .root = input.root,
        .path_name = "review",
        .metadata = text,
        .content_digest = crypto.Digest.standard.digest(text) catch return error.Unknown,
        .source = input,
    });
    return found.descriptor orelse error.ReadFailed;
}

test "native Pack reads exact manifest schema and warn-only unknown fields in ECMAScript key order" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var fixture: Fixture = .{
        .text = "{\"10\":1e9999,\"name\":\"prior\",\"require\":{},\"2\":0,\"name\":\"acme/review\",\"version\":\"1.2.0\",\"flows\":[\"nested/flows\"],\"skills\":[],\"requires\":{\"smithers\":\">=1.0\",\"anything\":null}}",
    };
    const found = (try pack.read(a, io, fixture.access(), "/pack/./")).ok;
    try std.testing.expectEqualStrings("acme/review", found.manifest.name);
    try std.testing.expectEqualStrings("/pack/./", found.dir);
    try std.testing.expectEqualStrings("nested/flows", found.manifest.flows[0]);
    try std.testing.expectEqual(@as(usize, 0), found.manifest.skills.?.len);
    try std.testing.expectEqualStrings(">=1.0", found.manifest.requires.?.smithers);
    for (found.warnings, [_][]const u8{ "Unknown pack manifest key: 2", "Unknown pack manifest key: 10", "Unknown pack manifest key: require" }) |warning, expected| {
        try std.testing.expect(warning.code == .unknown_pack_key);
        try std.testing.expectEqualStrings("/pack/pack.json", warning.path);
        try std.testing.expectEqualStrings(expected, warning.message);
    }
    fixture.text = null;
    const missing = (try pack.read(a, io, fixture.access(), "/pack")).failure;
    try std.testing.expectEqual(error.InvalidPack, missing.typed());
    try std.testing.expectEqual(error.FileNotFound, missing.cause.?);
    for ([_][]const u8{
        "{ not JSON",                                                      "[]",                                                              "{\"name\":\"x\"}", "{\"name\":\"x\",\"version\":\"\",\"flows\":[]}",
        "{\"name\":\"x\",\"version\":\"1\",\"flows\":[],\"skills\":null}", "{\"name\":\"x\",\"version\":\"1\",\"flows\":[],\"requires\":{}}",
    }) |text| {
        fixture.text = text;
        try std.testing.expectEqual(error.InvalidPack, (try pack.read(a, io, fixture.access(), "/pack")).failure.typed());
    }
    for ([_][]const u8{ "..", "../../outside", "/absolute", ".", "x\x00", "C:c", "flows//review", "flows\\review" }) |entry| {
        const quoted = try std.json.Stringify.valueAlloc(a, entry, .{});
        fixture.text = try std.fmt.allocPrint(a, "{{\"name\":\"x\",\"version\":\"1\",\"flows\":[],\"skills\":[{s}]}}", .{quoted});
        const bad = (try pack.read(a, io, fixture.access(), "/pack")).failure;
        try std.testing.expectEqual(error.InvalidPack, bad.typed());
        try std.testing.expect(std.mem.indexOf(u8, bad.message, quoted) != null);
    }
}

test "native Pack reproduces canonical lock digest, byte ordering and duplicate path identity" {
    var manifest = local_manifest;
    manifest.skills = &.{"skills"};
    manifest.requires = .{ .smithers = ">=1.0" };
    const one: pack.File = .{ .path = "flows/review/flow.mdx", .contents = "Review it.\n" };
    const two: pack.File = .{ .path = "skills/triage/SKILL.md", .contents = "Triage it.\n" };
    const actual = try pack.digest(allocator, .standard, manifest, &.{ one, two });
    try std.testing.expectEqualStrings("edefafe12d85981fe9294aba74263441ded75f9f677e64d2e354ee84aa89a5f1", &actual);
    try std.testing.expectEqual(actual, try pack.digest(allocator, .standard, manifest, &.{ two, one }));
    const repeated: pack.File = .{ .path = one.path, .contents = "Other text" };
    const address = try pack.digest(allocator, .standard, manifest, &.{ one, repeated });
    try std.testing.expectEqual(address, try pack.digest(allocator, .standard, manifest, &.{ repeated, one }));
    try std.testing.expect(!std.mem.eql(u8, &address, &try pack.digest(allocator, .standard, manifest, &.{one})));
    const unicode = try pack.digest(allocator, .standard, local_manifest, &.{.{ .path = "flows/café/技能.mdx", .contents = "Résumé 😀\n" }});
    try std.testing.expectEqualStrings("7de8830426fe7149524e29db51acaa556f221cfe379eacd87db206d665729772", &unicode);
    try std.testing.expectError(error.InvalidPack, pack.digest(allocator, .standard, manifest, &.{.{ .path = "../outside", .contents = "test" }}));
    try std.testing.expectError(error.InvalidPack, pack.digest(allocator, .standard, manifest, &.{.{ .path = "fixture", .contents = "\xff" }}));
}

test "native Pack compatibility follows pinned caret, tilde, partial, hyphen, JS precision and refusal rules" {
    const rows = [_]struct { []const u8, []const u8, bool }{
        .{ ">=1.0.0", "1.2.3", true },                       .{ ">=1.0.0", "0.9.0", false },        .{ "^1.2.0", "1.9.0", true },                 .{ "^1.2.0", "2.0.0", false },
        .{ "~1.2.0", "1.2.9", true },                        .{ "~1.2.0", "1.3.0", false },         .{ "1.2.3", "1.2.3", true },                  .{ "1.2.3", "1.2.4", false },
        .{ ">=1.0.0 <2.0.0", "1.5.0", true },                .{ ">=1.0.0 <2.0.0", "2.1.0", false }, .{ "<=1.2.3", "1.2.3", true },                .{ "<=1.2.3", "1.2.4", false },
        .{ ">1.2.3", "1.2.4", true },                        .{ ">1.2.3", "1.2.3", false },         .{ "<1.2.3", "1.2.2", true },                 .{ "<1.2.3", "1.2.3", false },
        .{ "=1.2.3", "1.2.3", true },                        .{ "^1.2.0", "1.1.0", false },         .{ "~1.2.3", "1.2.2", false },                .{ "~1.2.0", "2.2.0", false },
        .{ "^0.9.0", "1.0.0", false },                       .{ "*", "3.0.0", true },               .{ "1.2.3", "1.3.3", false },                 .{ "1.2.3", "2.2.3", false },
        .{ "^0.2.3", "0.2.9", true },                        .{ "^0.2.3", "0.9.0", false },         .{ "^0.2.3", "0.3.0", false },                .{ "^0.2.3", "0.2.2", false },
        .{ "^0.0.3", "0.0.3", true },                        .{ "^0.0.3", "0.0.4", false },         .{ "~1", "1.5.0", true },                     .{ "~1", "2.0.0", false },
        .{ "~1.2", "1.2.9", true },                          .{ "~1.2", "1.3.0", false },           .{ "^0", "0.5.0", true },                     .{ "^0", "1.0.0", false },
        .{ "^0.0", "0.0.7", true },                          .{ "^0.0", "0.1.0", false },           .{ "^1", "1.9.0", true },                     .{ "^1", "2.0.0", false },
        .{ "1", "1.4.2", true },                             .{ "1", "2.0.0", false },              .{ "=1.2", "1.2.5", true },                   .{ "=1.2", "1.3.0", false },
        .{ ">1", "1.9.9", false },                           .{ ">1", "2.0.0", true },              .{ ">1.2", "1.2.5", false },                  .{ ">1.2", "1.3.0", true },
        .{ "<=1", "1.9.9", true },                           .{ "<=1", "2.0.0", false },            .{ "<=1.2", "1.2.5", true },                  .{ "<=1.2", "1.3.0", false },
        .{ ">=1.2", "1.2.0", true },                         .{ "<1.2", "1.2.0", false },           .{ "1.0 - 1.2", "1.2.7", true },              .{ "1.0 - 1.2", "1.3.0", false },
        .{ ">=1.0.0", "1.0.0-rc.3", true },                  .{ ">= 1.0.0", "1.0.0-rc.0", true },   .{ "1.0.0 - 2.0.0", "1.0.0-rc.0", true },     .{ "", "1.0.0", false },
        .{ "   ", "1.0.0", false },                          .{ "||", "1.0.0", false },             .{ "*", "v1.2.0", false },                    .{ ">=1.0.0", "not-a-version", false },
        .{ "not-a-range", "1.0.0", false },                  .{ "1.x", "1.2.0", false },            .{ "1.*", "1.2.0", false },                   .{ "1.0 || 3.0", "1.2.0", false },
        .{ "*", "1.2.3-rc.1+pack", false },                  .{ "1.2.3", "01.2.03+pack", true },    .{ ">=\u{00A0}1.2 <\u{2028}2", "1.5", true }, .{ "=9007199254740992.0.0", "9007199254740993.0.0", true },
        .{ "=9007199254740992", "9007199254740992", false },
    };
    for (rows) |row| try std.testing.expectEqual(row[2], pack.compatible(row[0], row[1]));
}

test "native Pack source checks distinguish unreadable ranges and do not enumerate before all packs qualify" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var fx: Fixture = .{};
    const installed: pack.Installed = .{ .manifest = local_manifest, .dir = "/pack", .origin = .local };
    var other: pack.Installed = .{ .manifest = local_manifest, .dir = "/other/./vendor", .origin = .installed };
    other.manifest.requires = .{ .smithers = "||" };
    const configs: []const pack.Config = &.{
        .{ .pack = &installed, .access = fx.access() }, .{ .pack = &other, .access = fx.access() },
    };
    const scanner: registry.Discovery = .{ .context = &fx, .scan = Fixture.scan };
    const unreadable = (try pack.scan(a, io, configs, "1.0.0-rc.0", null, scanner)).failure;
    try std.testing.expectEqual(error.UnreadablePackRange, unreadable.typed());
    try std.testing.expectEqualStrings("/other/vendor/pack.json", unreadable.path);
    try std.testing.expectEqual(@as(usize, 0), fx.roots + fx.scans);
    other.manifest.requires = .{ .smithers = ">=2.0.0" };
    try std.testing.expectEqual(error.IncompatiblePack, (try pack.scan(a, io, configs, "1.0.0-rc.0", null, scanner)).failure.typed());
    try std.testing.expectEqual(@as(usize, 0), fx.roots + fx.scans);
    other.manifest.requires = .{ .smithers = "*" };
    try std.testing.expectEqual(error.IncompatiblePack, (try pack.checkCompatible(a, &other, "not-a-version")).failure.typed());
}

test "native Pack source projection preserves declared order and checks direct inputs and missing roots" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var fx: Fixture = .{};
    var installed: pack.Installed = .{ .manifest = local_manifest, .dir = "/pack/./", .origin = .local };
    installed.manifest.flows = &.{ "nested/flows", "pending" };
    installed.manifest.skills = &.{"nested/skills"};
    const projected = (try pack.sources(a, io, &installed, fx.access())).ok;
    for (projected, [_][]const u8{ "/pack/nested/flows", "/pack/pending", "/pack/nested/skills" }) |actual, expected| {
        try std.testing.expectEqualStrings(expected, actual.root);
        try std.testing.expectEqualStrings("/pack", actual.confinement_root.?);
        try std.testing.expectEqualStrings("pack:acme/review", actual.name);
        try std.testing.expect(actual.naming == .path and !actual.skills_only and actual.undeclared_capabilities == .none);
    }
    installed.manifest.flows = &.{"../../outside"};
    const escape = (try pack.sources(a, io, &installed, fx.access())).failure;
    try std.testing.expectEqual(error.InvalidPack, escape.typed());
    try std.testing.expectEqual(@as(usize, 3), fx.roots);
    try std.testing.expectEqual(@as(usize, 3), fx.probes);
    installed.manifest.flows = &.{"outside"};
    const physical_escape = (try pack.sources(a, io, &installed, fx.access())).failure;
    try std.testing.expectEqual(error.UnsafeModulePath, physical_escape.cause.?);
    fx.denied_root = true;
    installed.manifest.flows = &.{"pending"};
    try std.testing.expectEqual(error.PermissionDenied, (try pack.sources(a, io, &installed, fx.access())).failure.cause.?);
    try std.testing.expectEqual(@as(usize, 4), fx.probes);
}

test "native Pack discovery merges stable same-pack duplicates and local pack shadows" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var fx: Fixture = .{};
    var primary: pack.Installed = .{ .manifest = local_manifest, .dir = "/local", .origin = .local };
    primary.manifest.skills = &.{"skills"};
    primary.warnings = &.{.{ .code = .unknown_pack_key, .path = "/local/pack.json", .message = "Unknown pack manifest key: require" }};
    const equal: pack.Installed = .{ .manifest = local_manifest, .dir = "/equal", .origin = .local };
    const installed: pack.Installed = .{ .manifest = .{ .name = "vendor/review", .version = "0.4.1", .flows = &.{"flows"} }, .dir = "/installed", .origin = .installed };
    const configs: []const pack.Config = &.{
        .{ .pack = &installed, .access = fx.access() }, .{ .pack = &primary, .access = fx.access() }, .{ .pack = &equal, .access = fx.access() },
    };
    const result = (try pack.scan(a, io, configs, "1.0.0", null, .{ .context = &fx, .scan = Fixture.scan })).ok;
    try std.testing.expectEqual(@as(usize, 4), fx.scans);
    try std.testing.expectEqual(@as(usize, 1), result.entries.len);
    try std.testing.expectEqual(@as(usize, 4), result.warnings.len);
    const view = try registry.Descriptor.decodeWire(a, result.entries[0]);
    try std.testing.expectEqualStrings("/local/flows/review/flow.mdx", view.path);
    const provenance = view.value.object.get("provenance").?.object.get("pack").?.object;
    try std.testing.expectEqualStrings("acme/review", provenance.get("name").?.string);
    try std.testing.expectEqualStrings("1.2.0", provenance.get("version").?.string);
    try std.testing.expectEqualStrings("local", provenance.get("origin").?.string);
    try std.testing.expect(result.warnings[0].code == .unknown_pack_key);
    try std.testing.expect(result.warnings[1].code == .duplicate_name);
    try std.testing.expectEqualStrings("Duplicate flow name \"review\" in acme/review@1.2.0 (local); keeping first entry from \"/local/flows/review/flow.mdx\"", result.warnings[1].message);
    try std.testing.expect(result.warnings[2].code == .shadowed);
    try std.testing.expectEqualStrings("/equal/flows/review/flow.mdx", result.warnings[2].path);
    try std.testing.expect(result.warnings[3].code == .shadowed);
    try std.testing.expectEqualStrings("Flow \"review\" from acme/review@1.2.0 (local) shadows the one from vendor/review@0.4.1 (installed); the shadowed definition is not loaded", result.warnings[3].message);
}

test "native Pack refuses rescanned root substitutions and detached out-of-scope discovery rows" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const installed: pack.Installed = .{ .manifest = local_manifest, .dir = "/moving", .origin = .local };
    var fx: Fixture = .{ .deny_after_scan = true };
    const good: []const pack.Config = &.{.{ .pack = &installed, .access = fx.access() }};
    const scanner: registry.Discovery = .{ .context = &fx, .scan = Fixture.scan };
    try std.testing.expectEqual(error.PermissionDenied, (try pack.scan(a, io, good, "1.0.0", null, scanner)).failure.cause.?);
    fx = .{ .escaped_descriptor = true };
    try std.testing.expectEqual(error.InvalidDescriptor, (try pack.scan(a, io, good, "1.0.0", null, scanner)).failure.cause.?);
    fx = .{ .module_import = "../../../outside.ts" };
    try std.testing.expectEqual(error.InvalidDescriptor, (try pack.scan(a, io, good, "1.0.0", null, scanner)).failure.cause.?);
    fx = .{ .module_import = "../../shared/tool.ts" };
    const confined = (try pack.scan(a, io, good, "1.0.0", null, scanner)).ok;
    try std.testing.expectEqual(@as(usize, 1), confined.entries.len);
}

test "native Pack physical scope reads regular manifests and refuses escaping and relocated source roots" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Grant = struct {
        fn allow(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
            if (request.action != .@"fs:read") return error.PermissionDenied;
        }
    };
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "pack/flows/nested");
    try scratch.dir.createDir(io, "outside", .default_dir);
    try scratch.dir.writeFile(io, .{ .sub_path = "pack/pack.json", .data = "{\"name\":\"acme/review\",\"version\":\"1.2.0\",\"flows\":[\"flows/nested\"],\"skills\":[\"pending\"]}" });
    try scratch.dir.symLink(io, "../outside", "pack/escape", .{ .is_directory = true });
    try scratch.dir.symLink(io, "flows", "pack/inside-link", .{ .is_directory = true });
    const dir = try scratch.dir.openDir(io, "pack", .{ .follow_symlinks = false });
    defer dir.close(io);
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const length = try dir.realPath(io, &buffer);
    var ceiling = try cap.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var owner = try scoped.Scope.open(allocator, io, dir, buffer[0..length], &ceiling, .{ .context = null, .check = Grant.allow });
    defer owner.deinit();
    var access: pack.ScopedAccess = .{ .pinned = &owner };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const decoded = (try pack.read(a, io, access.service(), owner.root_label)).ok;
    var installed: pack.Installed = .{ .dir = decoded.dir, .manifest = decoded.manifest, .origin = .local };
    const confined = (try pack.sources(a, io, &installed, access.service())).ok;
    try std.testing.expectEqual(@as(usize, 2), confined.len);
    try std.testing.expect(std.mem.endsWith(u8, confined[1].root, "/pending"));
    for ([_][]const u8{ "escape", "inside-link" }) |entry| {
        installed.manifest.flows = &.{entry};
        const denied = (try pack.sources(a, io, &installed, access.service())).failure;
        try std.testing.expectEqual(error.UnsafeModulePath, denied.cause.?);
    }
    try scratch.dir.deleteFile(io, "pack/pack.json");
    try scratch.dir.symLink(io, "../outside/pack.json", "pack/pack.json", .{});
    try std.testing.expectEqual(error.UnsafeModulePath, (try pack.read(a, io, access.service(), owner.root_label)).failure.cause.?);
    try scratch.dir.rename("pack", scratch.dir, "retained", io);
    try scratch.dir.createDir(io, "pack", .default_dir);
    try scratch.dir.writeFile(io, .{ .sub_path = "pack/pack.json", .data = "{\"name\":\"foreign\",\"version\":\"9\",\"flows\":[]}" });
    try std.testing.expectEqual(error.ModuleFileChanged, (try pack.read(a, io, access.service(), owner.root_label)).failure.cause.?);
}
