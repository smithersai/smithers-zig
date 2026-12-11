// SPDX-License-Identifier: Apache-2.0
//! Byte-oriented ignore decisions from Jujutsu 1d7ce38 and gix-ignore 0.24.0.
//! The caller provides the ignore bytes for each directory it visits.
const std = @import("std");
const glob = @import("ignore/glob.zig");
const repo_path = @import("repo_path.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ InvalidRepoPath, IgnoreLimit, MatchLimit };
pub const PathKind = enum { file, directory };
pub const Decision = enum { unmatched, included, excluded };

pub const max_source_bytes = 1024 * 1024;
pub const max_path_bytes = 16 * 1024;
pub const max_pattern_bytes = 4096;
pub const max_patterns = 8192;
pub const max_scopes = 128;
const max_chain_bytes = 4 * max_source_bytes;
const max_match_work = 16 * 1024 * 1024;

const Rule = struct {
    pattern: glob.Pattern,
    basename_only: bool,
    directory_only: bool,
    decision: Decision,
};

/// An immutable scoped file. Descendant files borrow their parent matcher.
/// Keep the parent alive and in place through the lifetime of each descendant.
pub const GitIgnoreFile = struct {
    arena: ?std.heap.ArenaAllocator = null,
    parent: ?*const GitIgnoreFile = null,
    prefix: []const u8 = "",
    rules: []const Rule = &.{},
    chain_bytes: usize = 0,
    depth: usize = 0,

    pub const empty: GitIgnoreFile = .{};

    /// Prefix is a raw repository-relative directory path, with the empty
    /// string denoting the repository root. Patterns are owned by this file.
    pub fn chain(allocator: Allocator, parent: ?*const GitIgnoreFile, prefix: []const u8, input: []const u8) Error!GitIgnoreFile {
        try validatePath(prefix);
        if (input.len > max_source_bytes) return error.IgnoreLimit;
        const parent_bytes = if (parent) |file| file.chain_bytes else 0;
        const parent_depth = if (parent) |file| file.depth else 0;
        if (input.len > max_chain_bytes - parent_bytes or parent_depth >= max_scopes) return error.IgnoreLimit;

        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const directory = try owned.dupe(u8, prefix);
        const bytes = try owned.dupe(u8, stripBom(input));
        var rules: std.ArrayList(Rule) = .empty;
        var rest: []const u8 = bytes;
        while (rest.len != 0) {
            const newline = std.mem.findScalar(u8, rest, '\n');
            var line = rest[0 .. newline orelse rest.len];
            rest = if (newline) |end| rest[end + 1 ..] else "";
            if (newline != null and line.len != 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            const rule = try parseRule(owned, line) orelse continue;
            if (rules.items.len >= max_patterns) return error.IgnoreLimit;
            try rules.append(owned, rule);
        }
        return .{
            .arena = arena,
            .parent = parent,
            .prefix = directory,
            .rules = rules.items,
            .chain_bytes = parent_bytes + input.len,
            .depth = parent_depth + 1,
        };
    }

    /// As with `chain`, using a canonical Jujutsu internal path as the scope.
    pub fn chainRepoPath(allocator: Allocator, parent: ?*const GitIgnoreFile, prefix: []const u8, input: []const u8) Error!GitIgnoreFile {
        var decoded: [max_path_bytes]u8 = undefined;
        return chain(allocator, parent, try decodeRepoPath(prefix, &decoded), input);
    }

    pub fn deinit(file: *GitIgnoreFile) void {
        if (file.arena) |*arena| arena.deinit();
        file.* = .empty;
    }

    /// Matches the last applicable rule strictly against this path. Scanners
    /// use this when they already handle visits to ancestor directories.
    pub fn matchPath(file: *const GitIgnoreFile, path: []const u8, kind: PathKind) Error!Decision {
        return file.check(path, kind, false);
    }

    pub fn matchRepoPath(file: *const GitIgnoreFile, path: []const u8, kind: PathKind) Error!Decision {
        var decoded: [max_path_bytes]u8 = undefined;
        return file.matchPath(try decodeRepoPath(path, &decoded), kind);
    }

    /// Decides whether an untracked path is ignored, including exclusion by
    /// an ignored ancestor. A child's rule cannot reopen an excluded parent.
    pub fn isIgnored(file: *const GitIgnoreFile, path: []const u8, kind: PathKind) Error!bool {
        return try file.check(path, kind, true) == .excluded;
    }

    pub fn isIgnoredRepoPath(file: *const GitIgnoreFile, path: []const u8, kind: PathKind) Error!bool {
        var decoded: [max_path_bytes]u8 = undefined;
        return file.isIgnored(try decodeRepoPath(path, &decoded), kind);
    }

    fn check(file: *const GitIgnoreFile, path: []const u8, kind: PathKind, ancestors: bool) Error!Decision {
        try validatePath(path);
        var work: usize = max_match_work;
        var state: [max_path_bytes + 1]bool = undefined;
        if (ancestors) {
            var cursor: usize = 0;
            while (std.mem.findScalarPos(u8, path, cursor, '/')) |end| : (cursor = end + 1) {
                if (try file.matchExact(path[0..end], .directory, &state, &work) == .excluded) return .excluded;
            }
        }
        return file.matchExact(path, kind, &state, &work);
    }

    fn matchExact(file: *const GitIgnoreFile, path: []const u8, kind: PathKind, state: []bool, work: *usize) Error!Decision {
        if (path.len == 0) return .unmatched;
        const basename = if (std.mem.findScalarLast(u8, path, '/')) |last| path[last + 1 ..] else path;
        var current: ?*const GitIgnoreFile = file;
        while (current) |scope| : (current = scope.parent) {
            try glob.charge(work, 1 + @min(path.len, scope.prefix.len));
            const relative = stripScope(path, scope.prefix) orelse continue;
            var index = scope.rules.len;
            while (index > 0) {
                index -= 1;
                const rule = scope.rules[index];
                try glob.charge(work, 1);
                if (rule.directory_only and kind != .directory) continue;
                const input = if (rule.basename_only) basename else relative;
                if (try rule.pattern.matches(input, state, work)) return rule.decision;
            }
        }
        return .unmatched;
    }
};

fn stripScope(path: []const u8, prefix: []const u8) ?[]const u8 {
    if (prefix.len == 0) return path;
    if (path.len <= prefix.len + 1 or path[prefix.len] != '/') return null;
    if (!std.mem.startsWith(u8, path, prefix)) return null;
    return path[prefix.len + 1 ..];
}

fn parseRule(allocator: Allocator, input: []const u8) Error!?Rule {
    if (input.len == 0 or input[0] == '#') return null;
    var body = input;
    if (std.mem.startsWith(u8, body, "\\$")) body = body[1..];
    body = trimTrailingSpaces(body);
    if (body.len == 0) return null;
    const negative = body[0] == '!';
    if (negative or std.mem.startsWith(u8, body, "\\!") or std.mem.startsWith(u8, body, "\\#")) body = body[1..];
    if (allAsciiWhitespace(body)) return null;
    const absolute = body[0] == '/';
    if (absolute) body = body[1..];
    const directory_only = body.len != 0 and body[body.len - 1] == '/';
    if (directory_only) body = body[0 .. body.len - 1];
    if (body.len == 0) return null;
    if (body.len > max_pattern_bytes) return error.IgnoreLimit;
    const basename_only = !absolute and std.mem.findScalar(u8, body, '/') == null;
    const pattern = try glob.compile(allocator, body) orelse return null;
    return .{
        .pattern = pattern,
        .basename_only = basename_only,
        .directory_only = directory_only,
        .decision = if (negative) .included else .excluded,
    };
}

fn trimTrailingSpaces(line: []const u8) []const u8 {
    var trailing = line.len;
    var index: usize = 0;
    while (index < line.len) : (index += 1) {
        switch (line[index]) {
            ' ' => trailing = @min(trailing, index),
            '\\' => {
                if (index + 1 == line.len) return line;
                trailing = line.len;
                index += 1;
            },
            else => trailing = line.len,
        }
    }
    return line[0..trailing];
}

fn allAsciiWhitespace(bytes: []const u8) bool {
    for (bytes) |byte| switch (byte) {
        ' ', '\t', '\n', '\r', 0x0c => {},
        else => return false,
    };
    return true;
}

fn stripBom(bytes: []const u8) []const u8 {
    const marks = [_][]const u8{
        "\x00\x00\xfe\xff", "\xff\xfe\x00\x00", "\x84\x31\x95\x33", "\xdd\x73\x66\x73",
        "+/v8",             "+/v9",             "+/v+",             "+/v/",
        "\x0e\xfe\xff",     "\xef\xbb\xbf",     "\xf7\x64\x4c",     "\xfb\xee\x28",
        "\xfe\xff",         "\xff\xfe",
    };
    for (marks) |mark| {
        if (std.mem.startsWith(u8, bytes, mark)) return bytes[mark.len..];
    }
    return bytes;
}

fn validatePath(path: []const u8) Error!void {
    if (path.len > max_path_bytes) return error.IgnoreLimit;
    if (path.len == 0) return;
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidRepoPath;
    var split = std.mem.splitScalar(u8, path, '/');
    while (split.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.InvalidRepoPath;
    }
}

fn decodeRepoPath(path: []const u8, decoded: []u8) Error![]const u8 {
    if (path.len > max_path_bytes * 3) return error.IgnoreLimit;
    if (path.len == 0) return path;
    var split = std.mem.splitScalar(u8, path, '/');
    while (split.next()) |part| {
        if (!repo_path.isCanonicalComponent(part)) return error.InvalidRepoPath;
    }
    if (std.mem.findScalar(u8, path, 0) == null) return path;
    var source: usize = 0;
    var target: usize = 0;
    while (source < path.len) : (target += 1) {
        if (target == decoded.len) return error.IgnoreLimit;
        if (path[source] == 0) {
            _ = std.fmt.hexToBytes(decoded[target..][0..1], path[source + 1 ..][0..2]) catch return error.InvalidRepoPath;
            source += 3;
        } else {
            decoded[target] = path[source];
            source += 1;
        }
    }
    return decoded[0..target];
}

test {
    _ = @import("ignore/conformance.zig");
}
