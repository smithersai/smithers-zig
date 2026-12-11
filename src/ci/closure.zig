//! Dependency closure contract and a Zig strategy over an injected source snapshot.
const std = @import("std");
const crypto = @import("../crypto.zig");
const resource = @import("../capability/resource.zig");
const graph = @import("graph.zig");
const manifest = @import("manifest.zig");
const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Text = []const u8;

pub const ZigClosureError = error{
    ZigUnavailable,
    UnsupportedVersion,
    ConfigureFailed,
    UnknownStep,
    BuildStopped,
};

pub const Error = ZigClosureError || Allocator.Error || std.Io.Cancelable || error{MetadataLimit};
pub const FileError = Allocator.Error || std.Io.Cancelable || error{ ReadUnavailable, AccessDenied, SourceChanged, FileTooLarge };

pub const ClosureFile = struct { path: Text, digest: Text };
pub const OpenImport = struct { from: Text, specifier: Text };

pub const Closure = struct {
    strategy: Text = "zig",
    entries: []const Text,
    files: []const ClosureFile,
    packages: []const Text,
    unresolved: []const OpenImport,
    dynamic: []const OpenImport,
    directories: []const Text = &.{},

    pub fn isComplete(closure: Closure) bool {
        return closure.unresolved.len == 0 and closure.dynamic.len == 0;
    }

    pub fn isAffectedBy(closure: Closure, changed: []const Text) bool {
        if (!closure.isComplete()) return true;
        for (changed) |path| {
            for (closure.files) |file| {
                if (equal(file.path, path)) return true;
            }
            for (closure.directories) |directory| {
                const dir = if (std.mem.endsWith(u8, directory, "/")) directory[0 .. directory.len - 1] else directory;
                if (equal(dir, ".") or beneath(dir, path)) return true;
            }
        }
        return false;
    }

    pub fn jsonStringify(closure: Closure, out: *std.json.Stringify) std.Io.Writer.Error!void {
        try out.beginObject();
        inline for (.{ "strategy", "entries", "files", "packages", "unresolved", "dynamic" }) |field| {
            try out.objectField(field);
            try out.write(@field(closure, field));
        }
        if (closure.directories.len != 0) {
            try out.objectField("directories");
            try out.write(closure.directories);
        }
        try out.endObject();
    }
};

pub const OwnedClosure = struct {
    arena: Arena,
    value: Closure,

    pub fn deinit(owned: *OwnedClosure) void {
        owned.arena.deinit();
        owned.* = undefined;
    }
};

pub const Resolved = struct {
    /// Canonical repository-relative target, allocated with the supplied allocator.
    path: Text,
    kind: enum { file, directory, other },
    /// Whether a difference from the requested path is one direct alias.
    exact: bool = true,
};

/// All closures in a request must observe the same immutable source snapshot.
/// Implementations enforce root confinement through inspection and reads,
/// including protection against link substitution between them.
pub const FileSystem = struct {
    context: ?*anyopaque,
    inspect: *const fn (?*anyopaque, Allocator, std.Io, Text, Text) FileError!?Resolved,
    /// Returns allocator-owned file bytes, rejecting anything past the limit.
    read: *const fn (?*anyopaque, Allocator, std.Io, Text, Text, usize) FileError![]u8,
};

pub const Problem = struct { message: Text, file: ?Text = null };
pub const Status = enum { success, failure, skipped, @"skipped-oom", unknown };
pub const StepResult = struct {
    step: usize,
    status: Status,
    problems: []const Problem = &.{},
    outputs: []const Text = &.{},
};

pub const ManifestFile = struct { name: Text, bytes: []const u8 };

/// A coherent set of captured Zig build results and cache manifest bytes.
pub const Evidence = struct {
    configuration: ?Text = null,
    configuration_failed: bool = false,
    completed: bool = true,
    steps: []const StepResult = &.{},
    manifests: []const ManifestFile = &.{},
};

pub const Project = struct {
    /// Canonical absolute POSIX repository path and build directory.
    root: Text,
    directory: Text,
    version: Text,
};

pub const Limits = struct {
    manifest: manifest.Limits = .{},
    manifest_count: usize = 50_000,
    manifest_bytes: usize = 128 * 1024 * 1024,
    input_count: usize = 200_000,
    file_bytes: usize = 16 * 1024 * 1024,
};

pub const Services = struct {
    io: std.Io,
    fs: FileSystem,
    digest: crypto.Digest,
};

pub fn build(
    allocator: Allocator,
    services: Services,
    project: Project,
    configuration: graph.Graph,
    evidence: Evidence,
    entry: Text,
    limits: Limits,
) Error!OwnedClosure {
    if (!std.mem.startsWith(u8, project.version, "0.17.") or !validText(project.version)) return error.UnsupportedVersion;
    if (!validAbsolute(project.root) or !validAbsolute(project.directory) or !beneath(project.root, project.directory)) return error.ConfigureFailed;
    if (evidence.configuration_failed) return error.ConfigureFailed;
    if (!evidence.completed) return error.BuildStopped;
    if (!validText(entry) or entry.len == 0) return error.UnknownStep;
    const selected = configuration.find(entry) orelse return error.UnknownStep;

    var scratch: Arena = .init(allocator);
    defer scratch.deinit();
    const temp = scratch.allocator();
    const reached = try configuration.reach(temp, selected.index);
    const results = try temp.alloc(?*const StepResult, configuration.steps.len);
    @memset(results, null);
    for (evidence.steps) |*result| {
        if (result.step >= results.len or results[result.step] != null) return error.BuildStopped;
        results[result.step] = result;
    }
    var cache: Manifests = .{};
    defer cache.deinit(allocator);
    try cache.want(allocator, evidence.configuration);
    var output_budget = limits.input_count;
    for (reached) |index| {
        const result = results[index] orelse continue;
        if (result.status != .success) continue;
        if (result.outputs.len > output_budget) return error.MetadataLimit;
        output_budget -= result.outputs.len;
        for (result.outputs) |path| try cache.want(allocator, path);
    }
    try cache.load(allocator, evidence.manifests, limits);

    var draft: Draft = .{ .allocator = temp, .services = services, .project = project, .limits = limits };
    if (cache.inputs(evidence.configuration)) |inputs| {
        for (inputs) |input| try draft.admit("build.zig", input);
    } else try draft.addOpen(&draft.dynamic, "build.zig", "it reads something Zig does not track");
    for (reached) |index| {
        const step = configuration.steps[index];
        for (step.open) |reason| try draft.addOpen(&draft.dynamic, step.name, reason);
        for (step.paths) |path| try draft.declare(step.name, path);
        try draft.settle(step, results[index], &cache);
    }
    return draft.finish(allocator, entry);
}

const Manifests = struct {
    wanted: std.AutoHashMapUnmanaged([32]u8, ?manifest.Manifest) = .empty,

    fn deinit(cache: *Manifests, allocator: Allocator) void {
        var values = cache.wanted.valueIterator();
        while (values.next()) |value| {
            if (value.*) |*file| file.deinit();
        }
        cache.wanted.deinit(allocator);
    }

    fn want(cache: *Manifests, allocator: Allocator, path: ?Text) Allocator.Error!void {
        const output = manifest.outputOf(path orelse return) orelse return;
        const entry = try cache.wanted.getOrPut(allocator, output);
        if (!entry.found_existing) entry.value_ptr.* = null;
    }

    fn load(cache: *Manifests, allocator: Allocator, files: []const ManifestFile, limits: Limits) Error!void {
        if (cache.wanted.count() == 0) return;
        if (files.len > limits.manifest_count) return error.MetadataLimit;
        var bytes_left = limits.manifest_bytes;
        for (files) |file| {
            if (!manifest.isName(file.name)) continue;
            if (file.bytes.len > bytes_left) return error.MetadataLimit;
            bytes_left -= file.bytes.len;
            var decoded = manifest.decode(allocator, file.bytes, limits.manifest) catch |failure| switch (failure) {
                error.InvalidManifest, error.InvalidManifestName => continue,
                error.ManifestLimit => return error.MetadataLimit,
                error.OutOfMemory => return error.OutOfMemory,
            };
            var moved = false;
            defer if (!moved) decoded.deinit();
            const digest = manifest.outputDigest(file.name, decoded.inputs) catch |failure| switch (failure) {
                error.InvalidManifestName => return error.BuildStopped,
            };
            const slot = cache.wanted.getPtr(digest) orelse continue;
            if (slot.* != null) return error.BuildStopped;
            slot.* = decoded;
            moved = true;
        }
    }

    fn inputs(cache: *const Manifests, path: ?Text) ?[]const manifest.Input {
        const digest = manifest.outputOf(path orelse return null) orelse return null;
        const item = (cache.wanted.get(digest) orelse return null) orelse return null;
        return item.inputs;
    }
};

const Draft = struct {
    allocator: Allocator,
    services: Services,
    project: Project,
    limits: Limits,
    files: std.StringHashMapUnmanaged(void) = .empty,
    directories: std.StringHashMapUnmanaged(void) = .empty,
    packages: std.StringHashMapUnmanaged(void) = .empty,
    unresolved: std.ArrayList(OpenImport) = .empty,
    dynamic: std.ArrayList(OpenImport) = .empty,
    observed: usize = 0,

    fn account(draft: *Draft) Error!void {
        if (draft.observed >= draft.limits.input_count) return error.MetadataLimit;
        draft.observed += 1;
    }

    fn addOpen(draft: *Draft, list: *std.ArrayList(OpenImport), from: Text, specifier: Text) Error!void {
        try draft.account();
        try list.append(draft.allocator, .{
            .from = if (from.len != 0 and validText(from)) from else "build.zig",
            .specifier = if (validText(specifier)) specifier else "Zig reported unreadable metadata",
        });
    }

    fn admit(draft: *Draft, from: Text, input: manifest.Input) Error!void {
        try draft.account();
        switch (input.prefix) {
            .@"zig-lib" => try draft.packages.put(draft.allocator, try std.fmt.allocPrint(draft.allocator, "zig@{s}", .{draft.project.version}), {}),
            .@"local-cache" => {},
            .@"global-cache" => {
                if (!std.mem.startsWith(u8, input.path, "p/")) return;
                const tail = input.path[2..];
                const end = std.mem.findScalar(u8, tail, '/') orelse return;
                if (end != 0) try draft.packages.put(draft.allocator, tail[0..end], {});
            },
            .unknown => try draft.addOpen(&draft.unresolved, from, input.path),
            .cwd, .@"build-root" => {
                const relative = (try draft.locate(from, input.path)) orelse return;
                const destination = if (input.directory) &draft.directories else &draft.files;
                try destination.put(draft.allocator, relative, {});
            },
        }
    }

    fn locate(draft: *Draft, from: Text, path: Text) Error!?Text {
        if (!validText(path)) {
            try draft.addOpen(&draft.unresolved, from, path);
            return null;
        }
        const absolute = try std.fs.path.resolveAllocPosix(draft.allocator, &.{ draft.project.directory, path });
        if (!beneath(draft.project.root, absolute)) {
            try draft.packages.put(draft.allocator, "host", {});
            try draft.addOpen(&draft.dynamic, from, path);
            return null;
        }
        if (equal(draft.project.root, absolute)) {
            try draft.addOpen(&draft.dynamic, from, "the whole repository");
            return null;
        }
        var parts = std.mem.splitScalar(u8, path, '/');
        while (parts.next()) |part| {
            if (!equal(part, "..")) continue;
            try draft.addOpen(&draft.dynamic, from, path);
            break;
        }
        const skip = if (equal(draft.project.root, "/")) 1 else draft.project.root.len + 1;
        return absolute[skip..];
    }

    fn inspect(draft: *Draft, path: Text) Error!?Resolved {
        const fs = draft.services.fs;
        const resolved = fs.inspect(fs.context, draft.allocator, draft.services.io, draft.project.root, path) catch |failure| switch (failure) {
            error.OutOfMemory, error.Canceled => |e| return e,
            error.ReadUnavailable, error.AccessDenied, error.SourceChanged, error.FileTooLarge => return null,
        };
        const item = resolved orelse return null;
        if (!validRelative(item.path)) return null;
        return item;
    }

    fn declare(draft: *Draft, from: Text, path: Text) Error!void {
        try draft.account();
        const relative = (try draft.locate(from, path)) orelse return;
        const resolved = (try draft.inspect(relative)) orelse {
            try draft.addOpen(&draft.unresolved, from, path);
            return;
        };
        switch (resolved.kind) {
            .file => try draft.files.put(draft.allocator, relative, {}),
            .directory => try draft.directories.put(draft.allocator, relative, {}),
            .other => try draft.addOpen(&draft.unresolved, from, path),
        }
    }

    fn settle(draft: *Draft, step: graph.Step, result: ?*const StepResult, cache: *const Manifests) Error!void {
        const finished = result orelse {
            if (step.compiles()) try draft.addOpen(&draft.unresolved, step.name, "the step was not built");
            return;
        };
        if (finished.status != .success) {
            if (finished.problems.len == 0) {
                const reason = try std.fmt.allocPrint(draft.allocator, "the step ended as {s}", .{@tagName(finished.status)});
                try draft.addOpen(&draft.unresolved, step.name, reason);
            }
            for (finished.problems) |problem| try draft.addOpen(&draft.unresolved, problem.file orelse step.name, problem.message);
            return;
        }
        var listed = false;
        for (finished.outputs) |output| {
            const records = cache.inputs(output) orelse continue;
            listed = listed or records.len != 0;
            for (records) |input| try draft.admit(step.name, input);
        }
        if (step.compiles() and !listed) {
            try draft.addOpen(&draft.unresolved, step.name, "the compiler left no list of the files it read");
        }
    }

    fn finish(draft: *Draft, allocator: Allocator, entry: Text) Error!OwnedClosure {
        var arena: Arena = .init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const entries = try owned.alloc(Text, 1);
        entries[0] = try owned.dupe(u8, entry);
        const value: Closure = .{
            .entries = entries,
            .files = try draft.digestFiles(allocator, owned),
            .packages = try sortedKeys(owned, draft.packages),
            .directories = try draft.finishDirectories(owned),
            .unresolved = try finishOpen(owned, draft.unresolved.items),
            .dynamic = try finishOpen(owned, draft.dynamic.items),
        };
        return .{ .arena = arena, .value = value };
    }

    fn digestFiles(draft: *Draft, allocator: Allocator, owned: Allocator) Error![]ClosureFile {
        const fs = draft.services.fs;
        var digests: std.StringHashMapUnmanaged([64]u8) = .empty;
        var files = draft.files.keyIterator();
        while (files.next()) |file| {
            const source = (try draft.inspect(file.*)) orelse {
                try draft.addOpen(&draft.unresolved, file.*, "the file cannot be read");
                continue;
            };
            if (source.kind != .file) {
                try draft.addOpen(&draft.unresolved, file.*, "the file cannot be read");
                continue;
            }
            if (!source.exact) try draft.addOpen(&draft.dynamic, file.*, "a directory or link chain cannot be tracked exactly");
            const digest = digests.get(source.path) orelse read: {
                const bytes = fs.read(fs.context, allocator, draft.services.io, draft.project.root, source.path, draft.limits.file_bytes) catch |failure| switch (failure) {
                    error.OutOfMemory, error.Canceled => |e| return e,
                    error.ReadUnavailable, error.AccessDenied, error.SourceChanged, error.FileTooLarge => {
                        try draft.addOpen(&draft.unresolved, file.*, "the file cannot be read");
                        continue;
                    },
                };
                defer allocator.free(bytes);
                if (bytes.len > draft.limits.file_bytes) {
                    try draft.addOpen(&draft.unresolved, file.*, "the file cannot be read");
                    continue;
                }
                const digest = draft.services.digest.digest(bytes) catch |failure| switch (failure) {
                    error.DigestFailed => {
                        try draft.addOpen(&draft.unresolved, file.*, "the file cannot be read");
                        continue;
                    },
                };
                try digests.put(draft.allocator, source.path, digest);
                break :read digest;
            };
            try digests.put(draft.allocator, file.*, digest);
        }
        const result = try owned.alloc(ClosureFile, digests.count());
        var iter = digests.iterator();
        var count: usize = 0;
        while (iter.next()) |item| : (count += 1) {
            result[count] = .{
                .path = try owned.dupe(u8, item.key_ptr.*),
                .digest = try owned.dupe(u8, item.value_ptr),
            };
        }
        std.mem.sort(ClosureFile, result, {}, fileLess);
        return result;
    }

    fn finishDirectories(draft: *Draft, owned: Allocator) Error![]Text {
        var dirs: std.StringHashMapUnmanaged(void) = .empty;
        var original = draft.directories.keyIterator();
        while (original.next()) |path| {
            try dirs.put(draft.allocator, path.*, {});
            if (try draft.inspect(path.*)) |actual| {
                if (actual.kind == .directory) {
                    try dirs.put(draft.allocator, actual.path, {});
                    if (actual.exact and equal(actual.path, path.*)) continue;
                }
            }
            try draft.addOpen(&draft.dynamic, path.*, "a directory or link chain cannot be tracked exactly");
        }
        return sortedKeys(owned, dirs);
    }
};

fn sortedKeys(owned: Allocator, set: std.StringHashMapUnmanaged(void)) Allocator.Error![]Text {
    const output = try owned.alloc(Text, set.count());
    var keys = set.keyIterator();
    for (output) |*path| path.* = try owned.dupe(u8, keys.next().?.*);
    std.mem.sort(Text, output, {}, less);
    return output;
}

fn finishOpen(owned: Allocator, notes: []OpenImport) Allocator.Error![]OpenImport {
    std.mem.sort(OpenImport, notes, {}, openLess);
    const result = try owned.alloc(OpenImport, notes.len);
    var count: usize = 0;
    for (notes, 0..) |note, index| {
        if (index > 0 and equal(notes[index - 1].from, note.from) and equal(notes[index - 1].specifier, note.specifier)) continue;
        result[count] = .{ .from = try owned.dupe(u8, note.from), .specifier = try owned.dupe(u8, note.specifier) };
        count += 1;
    }
    return result[0..count];
}

fn openLess(_: void, left: OpenImport, right: OpenImport) bool {
    if (equal(left.from, right.from)) return less({}, left.specifier, right.specifier);
    return less({}, left.from, right.from);
}

fn fileLess(_: void, left: ClosureFile, right: ClosureFile) bool {
    return less({}, left.path, right.path);
}

fn less(_: void, left: Text, right: Text) bool {
    return resource.utf16Order(left, right) == .lt;
}

fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}

fn validText(text: Text) bool {
    return std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

fn validRelative(path: Text) bool {
    if (path.len == 0 or !validText(path)) return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or equal(part, ".") or equal(part, "..")) return false;
    }
    return true;
}

fn validAbsolute(path: Text) bool {
    return path.len > 0 and path[0] == '/' and (path.len == 1 or validRelative(path[1..]));
}

fn beneath(directory: Text, path: Text) bool {
    if (equal(directory, path)) return true;
    if (equal(directory, "/")) return std.mem.startsWith(u8, path, "/");
    return path.len > directory.len and path[directory.len] == '/' and std.mem.startsWith(u8, path, directory);
}
