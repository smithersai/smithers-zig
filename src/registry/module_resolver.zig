//! Static registry resolver following the pinned Smithers ModuleClosure probe order.
const std = @import("std");
const file_service = @import("module_resolver_files.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Object = std.json.ObjectMap;

pub const Files = file_service.Files;
pub const PinnedFiles = file_service.Pinned;
pub const Error = file_service.Error || error{ModuleResolutionLimit};

const suffixes = [_][]const u8{ ".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs", ".json", ".vibe" };
const index_names = [_][]const u8{ "index.ts", "index.tsx", "index.mts", "index.js", "index.mjs", "index.vibe" };
const vibe_suffixes = [_][]const u8{ ".ts", ".tsx", ".vibe", ".js", ".jsx" };
const vibe_index_names = [_][]const u8{ "index.ts", "index.tsx", "index.vibe", "index.js", "index.jsx" };

pub const Options = struct {
    path_bytes: usize = 4096,
    config_bytes: usize = 1024 * 1024,
    total_config_bytes: usize = 32 * 1024 * 1024,
    config_depth: usize = 64,
    config_evaluations: usize = 4096,
    candidates: usize = 16_384,
};

pub const Refusal = enum {
    missing_relative_file,
    outside_authority,
    absolute_specifier,
    unmapped_package_import,
    external_package_target,
    package_self_import,
    oversized_config,
    config_nesting_limit,
    config_inheritance_limit,
};

pub const Problem = struct { reason: Refusal, detail: []const u8 };

pub const Resolution = struct {
    arena: std.heap.ArenaAllocator,
    /// Unique normalized authority-relative files in pinned probe order.
    targets: []const []const u8,
    problems: []const Problem,
    /// A literal built-in or bare import left to the host's loader.
    host_import: bool,
    /// Exactly one configured local leaf (before candidate probing) is
    /// required for the snapshot to link a package imports specifier.
    package_targets: usize,

    pub fn deinit(self: *Resolution) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const Resolver = struct {
    files: Files,
    /// Trusted identity label for the same authority, for absolute config
    /// targets and eventual link records. It is never opened as a path.
    root_label: []const u8,
    options: Options = .{},

    pub fn resolve(self: Resolver, allocator: Allocator, io: Io, importer: []const u8, specifier: []const u8) Error!Resolution {
        if (!validRoot(self.root_label) or !file_service.validRelative(importer)) return error.InvalidModulePath;
        if (importer.len > self.options.path_bytes or self.root_label.len > self.options.path_bytes or
            specifier.len > self.options.path_bytes) return error.ModuleResolutionLimit;
        if (!std.unicode.utf8ValidateSlice(specifier) or std.mem.indexOfScalar(u8, specifier, 0) != null)
            return error.InvalidModulePath;
        try io.checkCancel();
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const a = scratch.allocator();
        const dir = file_service.directory(importer);
        var state: State = .{ .resolver = self, .allocator = a, .io = io, .vibe = std.mem.endsWith(u8, importer, ".vibe") };

        const host = if (isAbsolute(specifier)) blk: {
            try state.refuse(.absolute_specifier, specifier);
            break :blk false;
        } else if (isRelative(specifier)) blk: {
            const base = state.path(dir, specifier) catch |err| switch (err) {
                error.OutsideAuthority => {
                    try state.refuse(.outside_authority, specifier);
                    break :blk false;
                },
                else => |reason| return reason,
            };
            if (!try state.addResolution(base)) try state.refuse(.missing_relative_file, specifier);
            break :blk false;
        } else if (std.mem.startsWith(u8, specifier, "node:") or std.mem.startsWith(u8, specifier, "bun:") or
            std.mem.eql(u8, specifier, "module"))
            true
        else
            try state.bare(dir, specifier);

        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const output = arena.allocator();
        const paths = try output.alloc([]const u8, state.targets.items.len);
        for (paths, state.targets.items) |*path, source| path.* = try output.dupe(u8, source);
        const problems = try output.alloc(Problem, state.problems.items.len);
        for (problems, state.problems.items) |*problem, source| {
            problem.* = .{ .reason = source.reason, .detail = try output.dupe(u8, source.detail) };
        }
        try io.checkCancel();
        return .{
            .arena = arena,
            .targets = paths,
            .problems = problems,
            .host_import = host,
            .package_targets = state.package_targets,
        };
    }
};

const State = struct {
    resolver: Resolver,
    allocator: Allocator,
    io: Io,
    vibe: bool,
    targets: std.ArrayList([]const u8) = .empty,
    target_set: std.StringHashMapUnmanaged(void) = .empty,
    problems: std.ArrayList(Problem) = .empty,
    kinds: std.StringHashMapUnmanaged(file_service.Kind) = .empty,
    configs: std.StringHashMapUnmanaged(?Object) = .empty,
    inherited: std.StringHashMapUnmanaged(Effective) = .empty,
    ancestors: std.ArrayList([]const u8) = .empty,
    config_bytes: usize = 0,
    probes: usize = 0,
    package_targets: usize = 0,

    fn bare(state: *State, dir: []const u8, specifier: []const u8) Error!bool {
        var folder = dir;
        while (true) {
            try state.ancestors.append(state.allocator, folder);
            if (folder.len == 0) break;
            folder = file_service.directory(folder);
        }
        var package: ?Object = null;
        var package_dir: []const u8 = "";
        for (state.ancestors.items) |candidate| {
            package = try state.config(try state.join(candidate, "package.json"));
            if (package != null) {
                package_dir = candidate;
                break;
            }
        }
        if (std.mem.startsWith(u8, specifier, "#")) {
            var matched = false;
            if (objectField(package, "imports")) |fields| {
                for (fields.keys(), fields.values()) |key, target| {
                    const star = matchPattern(key, specifier) orelse continue;
                    matched = true;
                    try state.packageTarget(package_dir, target, star);
                }
            }
            if (!matched) try state.refuse(.unmapped_package_import, specifier);
            return state.targets.items.len == 0;
        }

        if (package) |json| if (json.get("name")) |name| {
            if (name == .string and std.mem.eql(u8, name.string, packageName(specifier)) and json.contains("exports"))
                try state.refuse(.package_self_import, specifier);
        };
        for (state.ancestors.items) |candidate| {
            for ([_][]const u8{ "tsconfig.json", "jsconfig.json" }) |name| {
                const file = try state.join(candidate, name);
                const json = (try state.config(file)) orelse continue;
                var chain: std.ArrayList([]const u8) = .empty;
                defer chain.deinit(state.allocator);
                var evaluated: usize = 0;
                const mapping = state.effective(file, json, &chain, &evaluated) catch |err| switch (err) {
                    error.InheritanceLimit => {
                        try state.refuse(.config_inheritance_limit, file);
                        continue;
                    },
                    else => |cause| return cause,
                };
                if (mapping.paths) |paths| for (paths.entries.keys(), paths.entries.values()) |key, values| {
                    const star = matchPattern(key, specifier) orelse continue;
                    if (values != .array) continue;
                    for (values.array.items) |value| if (value == .string) {
                        const target = try state.expand(value.string, star);
                        try state.addMapping(mapping.base_url orelse paths.directory, target);
                    };
                };
                if (mapping.base_url) |base| try state.addMapping(base, specifier);
            }
        }
        return state.targets.items.len == 0;
    }

    fn packageTarget(state: *State, dir: []const u8, value: Json, star: []const u8) Error!void {
        switch (value) {
            .string => |leaf| {
                if (!std.mem.startsWith(u8, leaf, "./")) return state.refuse(.external_package_target, leaf);
                state.package_targets += 1;
                try state.addMapping(dir, try state.expand(leaf, star));
            },
            .array => |list| for (list.items) |item| try state.packageTarget(dir, item, star),
            .object => |object| for (object.values()) |item| try state.packageTarget(dir, item, star),
            else => {},
        }
    }

    const Paths = struct { entries: Object, directory: []const u8 };
    const Effective = struct {
        paths: ?Paths = null,
        base_url: ?[]const u8 = null,
        depth: usize = 1,
        cycle: bool = false,
    };
    const ConfigError = Error || error{InheritanceLimit};

    fn effective(state: *State, file: []const u8, json: Object, chain: *std.ArrayList([]const u8), evaluated: *usize) ConfigError!Effective {
        const limit = @min(state.resolver.options.config_depth, 64);
        if (chain.items.len >= limit) return error.InheritanceLimit;
        if (state.inherited.get(file)) |cached| {
            if (cached.depth > limit - chain.items.len) return error.InheritanceLimit;
            return cached;
        }
        if (evaluated.* >= @min(state.resolver.options.config_evaluations, 4096)) return error.InheritanceLimit;
        evaluated.* += 1;
        try state.io.checkCancel();
        try chain.append(state.allocator, file);
        defer _ = chain.pop();
        const dir = file_service.directory(file);
        var result: Effective = .{};
        if (json.get("extends")) |extends| {
            const parents = if (extends == .array) extends.array.items else (&extends)[0..1];
            for (parents) |parent| {
                if (parent != .string or parent.string.len == 0) continue;
                const extended = (try state.findParent(dir, parent.string, chain)) orelse continue;
                result.cycle = result.cycle or extended.cycle;
                const inherited = try state.effective(extended.path, extended.json orelse continue, chain, evaluated);
                result.depth = @max(result.depth, inherited.depth + 1);
                result.cycle = result.cycle or inherited.cycle;
                if (inherited.paths) |paths| result.paths = paths;
                if (inherited.base_url) |base| result.base_url = base;
            }
        }
        if (objectField(json, "compilerOptions")) |options| {
            if (options.get("baseUrl")) |base| if (base == .string) {
                result.base_url = try state.configPath(dir, base.string);
            };
            if (objectField(options, "paths")) |paths| result.paths = .{ .entries = paths, .directory = dir };
        }
        if (!result.cycle) try state.inherited.put(state.allocator, file, result);
        return result;
    }

    const Parent = struct { path: []const u8, json: ?Object, cycle: bool };
    fn findParent(state: *State, dir: []const u8, item: []const u8, chain: *const std.ArrayList([]const u8)) Error!?Parent {
        if (std.mem.startsWith(u8, item, ".") or std.mem.startsWith(u8, item, "/")) {
            const base = (try state.configPath(dir, item)) orelse return null;
            return state.firstParent(base, chain);
        }
        if (isAbsolute(item)) {
            try state.refuse(.outside_authority, item);
            return null;
        }
        var skipped: ?Parent = null;
        for (state.ancestors.items) |ancestor| {
            const installed = try state.join(ancestor, "node_modules");
            const base = (try state.configPath(installed, item)) orelse continue;
            if (try state.firstParent(base, chain)) |parent| {
                if (parent.json != null) return .{ .path = parent.path, .json = parent.json, .cycle = parent.cycle or skipped != null };
                skipped = parent;
            }
        }
        return skipped;
    }

    fn firstParent(state: *State, base: []const u8, chain: *const std.ArrayList([]const u8)) Error!?Parent {
        const options = [_][]const u8{ base, try state.concat(base, ".json"), try state.join(base, "tsconfig.json") };
        var cycle: ?Parent = null;
        for (options) |file| {
            if (file.len == 0) continue;
            const json = (try state.config(file)) orelse continue;
            for (chain.items) |seen| {
                if (std.mem.eql(u8, file, seen)) {
                    cycle = .{ .path = file, .json = null, .cycle = true };
                    break;
                }
            } else return .{ .path = file, .json = json, .cycle = cycle != null };
        }
        return cycle;
    }

    fn config(state: *State, file: []const u8) Error!?Object {
        if (state.configs.get(file)) |cached| return cached;
        try state.admitProbe();
        const bytes = state.resolver.files.read(state.resolver.files.context, state.allocator, state.io, file, @min(state.resolver.options.config_bytes, 1024 * 1024)) catch |err| switch (err) {
            error.ModuleFileTooLarge => {
                try state.refuse(.oversized_config, file);
                try state.configs.put(state.allocator, file, null);
                return null;
            },
            else => |cause| return cause,
        };
        const parsed = if (bytes) |input| blk: {
            state.config_bytes = std.math.add(usize, state.config_bytes, input.len) catch return error.ModuleResolutionLimit;
            if (state.config_bytes > state.resolver.options.total_config_bytes) return error.ModuleResolutionLimit;
            break :blk try state.parseConfig(input, file);
        } else null;
        try state.configs.put(state.allocator, file, parsed);
        return parsed;
    }

    fn parseConfig(state: *State, source: []u8, path_name: []const u8) Error!?Object {
        const cleaned = cleanConfig(source) catch |err| switch (err) {
            error.ConfigNestingLimit => {
                try state.refuse(.config_nesting_limit, path_name);
                return null;
            },
            error.InvalidConfig => return null,
        };
        const value = std.json.parseFromSliceLeaky(Json, state.allocator, cleaned, .{
            .duplicate_field_behavior = .use_last,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        return if (value == .object) value.object else null;
    }

    fn addMapping(state: *State, directory: []const u8, value: []const u8) Error!void {
        const base = (try state.configPath(directory, value)) orelse return;
        _ = try state.addResolution(base);
    }

    fn configPath(state: *State, dir: []const u8, value: []const u8) Error!?[]const u8 {
        return state.path(dir, value) catch |err| switch (err) {
            error.OutsideAuthority => {
                try state.refuse(.outside_authority, value);
                return null;
            },
            else => |cause| return cause,
        };
    }

    fn addResolution(state: *State, base: []const u8) Error!bool {
        const selected = (try state.selectFile(base)) orelse return false;
        const result = try state.target_set.getOrPut(state.allocator, selected);
        if (!result.found_existing) try state.targets.append(state.allocator, selected);
        return true;
    }

    fn selectFile(state: *State, base: []const u8) Error!?[]const u8 {
        if (base.len != 0) {
            if (try state.isFile(base)) return base;
            const counterparts: []const []const u8 = if (std.mem.endsWith(u8, base, ".js"))
                if (state.vibe) &.{ ".vibe", ".ts", ".tsx" } else &.{ ".ts", ".tsx" }
            else if (std.mem.endsWith(u8, base, ".mjs"))
                &.{".mts"}
            else if (std.mem.endsWith(u8, base, ".cjs"))
                &.{".cts"}
            else
                &.{};
            for (counterparts) |extension| {
                const ext_len: usize = if (std.mem.endsWith(u8, base, ".js")) 3 else 4;
                const file = try state.concat(base[0 .. base.len - ext_len], extension);
                if (try state.isFile(file)) return file;
            }
            for (if (state.vibe) &vibe_suffixes else &suffixes) |suffix| {
                const file = try state.concat(base, suffix);
                if (try state.isFile(file)) return file;
            }
        }
        for (if (state.vibe) &vibe_index_names else &index_names) |name| {
            const file = try state.join(base, name);
            if (try state.isFile(file)) return file;
        }
        return null;
    }

    fn isFile(state: *State, name: []const u8) Error!bool {
        if (state.kinds.get(name)) |cached| return cached == .file;
        try state.admitProbe();
        const kind = try state.resolver.files.kind(state.resolver.files.context, state.io, name);
        try state.kinds.put(state.allocator, name, kind);
        return kind == .file;
    }

    fn admitProbe(state: *State) Error!void {
        if (state.probes >= state.resolver.options.candidates) return error.ModuleResolutionLimit;
        state.probes += 1;
        try state.io.checkCancel();
    }

    fn path(state: *State, dir: []const u8, value: []const u8) (Error || error{OutsideAuthority})![]const u8 {
        if (value.len > state.resolver.options.path_bytes) return error.ModuleResolutionLimit;
        if (std.mem.indexOfAny(u8, value, "\x00\\") != null) return error.InvalidModulePath;
        if (std.mem.startsWith(u8, value, "/")) {
            // Normalize spelling before checking the explicitly named authority.
            const label = try state.normalize("", value);
            const root = state.resolver.root_label[1..];
            if (root.len == 0) return label;
            if (std.mem.eql(u8, root, label)) return "";
            if (!std.mem.startsWith(u8, label, root) or label.len <= root.len or label[root.len] != '/')
                return error.OutsideAuthority;
            return label[root.len + 1 ..];
        }
        if (isAbsolute(value)) return error.OutsideAuthority;
        return state.normalize(dir, value);
    }

    fn normalize(state: *State, dir: []const u8, value: []const u8) (Error || error{OutsideAuthority})![]const u8 {
        var output: std.ArrayList(u8) = .empty;
        defer output.deinit(state.allocator);
        try output.appendSlice(state.allocator, dir);
        var parts = std.mem.tokenizeScalar(u8, value, '/');
        while (parts.next()) |part| {
            if (std.mem.eql(u8, part, ".")) continue;
            if (std.mem.eql(u8, part, "..")) {
                if (output.items.len == 0) return error.OutsideAuthority;
                output.items.len = file_service.directory(output.items).len;
            } else {
                if (output.items.len != 0) try output.append(state.allocator, '/');
                try output.appendSlice(state.allocator, part);
            }
            if (output.items.len > state.resolver.options.path_bytes) return error.ModuleResolutionLimit;
        }
        return output.toOwnedSlice(state.allocator);
    }

    fn join(state: *State, parent: []const u8, child: []const u8) Error![]const u8 {
        if (parent.len == 0) return child;
        return state.concatParts(&.{ parent, "/", child });
    }

    fn concat(state: *State, prefix: []const u8, tail: []const u8) Error![]const u8 {
        return state.concatParts(&.{ prefix, tail });
    }

    fn concatParts(state: *State, parts: []const []const u8) Error![]const u8 {
        var length: usize = 0;
        for (parts) |part| length +|= part.len;
        if (length > state.resolver.options.path_bytes) return error.ModuleResolutionLimit;
        return std.mem.concat(state.allocator, u8, parts);
    }

    fn expand(state: *State, pattern: []const u8, star: []const u8) Error![]const u8 {
        const stars = std.mem.count(u8, pattern, "*");
        if (stars == 0) return pattern;
        const length = (pattern.len - stars) +| (stars *| star.len);
        if (length > state.resolver.options.path_bytes) return error.ModuleResolutionLimit;
        const out = try state.allocator.alloc(u8, length);
        const written = std.mem.replace(u8, pattern, "*", star, out);
        if (written != stars) return error.ModuleResolutionLimit;
        return out;
    }

    fn refuse(state: *State, reason: Refusal, detail: []const u8) Error!void {
        for (state.problems.items) |problem| {
            if (problem.reason == reason and std.mem.eql(u8, detail, problem.detail)) return;
        }
        try state.problems.append(state.allocator, .{ .reason = reason, .detail = try state.allocator.dupe(u8, detail) });
    }
};

fn validRoot(root: []const u8) bool {
    return root.len != 0 and root[0] == '/' and (root.len == 1 or file_service.validRelative(root[1..]));
}

fn isAbsolute(value: []const u8) bool {
    if (value.len == 0) return false;
    if (value[0] == '/' or value[0] == '\\') return true;
    if (value.len >= 5 and std.ascii.eqlIgnoreCase(value[0..5], "file:")) return true;
    return value.len >= 3 and std.ascii.isAlphabetic(value[0]) and value[1] == ':' and (value[2] == '/' or value[2] == '\\');
}

fn isRelative(value: []const u8) bool {
    return std.mem.startsWith(u8, value, "./") or std.mem.startsWith(u8, value, "../");
}

fn matchPattern(key: []const u8, specifier: []const u8) ?[]const u8 {
    const star = std.mem.indexOfScalar(u8, key, '*') orelse return if (std.mem.eql(u8, key, specifier)) "" else null;
    const suffix = key[star + 1 ..];
    if (specifier.len < star + suffix.len or !std.mem.startsWith(u8, specifier, key[0..star]) or
        !std.mem.endsWith(u8, specifier, suffix)) return null;
    return specifier[star .. specifier.len - suffix.len];
}

fn objectField(json: ?Object, key: []const u8) ?Object {
    const value = (json orelse return null).get(key) orelse return null;
    return if (value == .object) value.object else null;
}

fn packageName(specifier: []const u8) []const u8 {
    const slash = std.mem.indexOfScalar(u8, specifier, '/') orelse return specifier;
    if (specifier[0] != '@') return specifier[0..slash];
    return if (std.mem.indexOfScalarPos(u8, specifier, slash + 1, '/')) |next| specifier[0..next] else specifier;
}

/// Strip JSONC comments and trailing commas without altering quoted strings.
fn cleanConfig(input: []u8) error{ InvalidConfig, ConfigNestingLimit }![]const u8 {
    const bytes = if (std.mem.startsWith(u8, input, "\xef\xbb\xbf")) input[3..] else input;
    var cursor: usize = 0;
    var nesting: usize = 0;
    var comma: ?usize = null;
    var previous: u8 = 0;
    while (cursor < bytes.len) {
        const current = bytes[cursor];
        if (std.ascii.isWhitespace(current)) {
            cursor += 1;
            continue;
        }
        if (current == '/' and cursor + 1 < bytes.len) {
            const start = cursor;
            if (bytes[cursor + 1] == '/') {
                cursor += 2;
                while (cursor < bytes.len and bytes[cursor] != '\n' and bytes[cursor] != '\r') cursor += 1;
            } else if (bytes[cursor + 1] == '*') {
                const size = std.mem.indexOf(u8, bytes[cursor + 2 ..], "*/") orelse return error.InvalidConfig;
                cursor += size + 4;
            } else return error.InvalidConfig;
            @memset(bytes[start..cursor], ' ');
            continue;
        }
        switch (current) {
            '"' => {
                cursor += 1;
                while (cursor < bytes.len and bytes[cursor] != '"') : (cursor += 1) {
                    if (bytes[cursor] == '\\') cursor += 1;
                }
                if (cursor >= bytes.len) return error.InvalidConfig;
            },
            '[', '{' => {
                if (nesting == 64) return error.ConfigNestingLimit;
                nesting += 1;
            },
            ']', '}' => {
                if (nesting == 0) return error.InvalidConfig;
                nesting -= 1;
                if (comma) |position| bytes[position] = ' ';
            },
            else => {},
        }
        comma = if (current == ',' and previous != '[' and previous != '{' and previous != ',' and previous != ':')
            cursor
        else
            null;
        previous = current;
        cursor += 1;
    }
    return bytes;
}

test {
    _ = @import("module_resolver_conformance.zig");
}
