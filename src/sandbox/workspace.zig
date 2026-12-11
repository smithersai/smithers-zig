//! Deterministic path and Jujutsu workspace admission rules.
const std = @import("std");
const admission = @import("admission.zig");
const identity = @import("identity.zig");

pub const Configuration = struct {
    workspaces_root: []const u8,
    workspace_prefix: []const u8 = identity.default_workspace_prefix,
    base_revision: ?[]const u8 = null,
    git_enabled: bool = true,
    network: ?admission.NetworkPolicy = null,
    limits: admission.ResourceLimits = .{},

    pub fn validate(config: Configuration) admission.AdmissionError!void {
        try validateWorkspaceRoot(config.workspaces_root);
        // Jujutsu lanes use host processes and offer no provider-owned isolation ceilings.
        const capabilities: admission.ProviderCapabilities = .{};
        try capabilities.admit(config.network, config.limits);
        if (config.base_revision) |revision| try validateBaseRevision(revision, config.git_enabled);
        try identity.validateWorkspacePrefix(config.workspace_prefix);
    }
};

pub fn validateWorkspaceRoot(root: []const u8) admission.AdmissionError!void {
    if ((!std.mem.startsWith(u8, root, "/") and !windowsAbsolute(root)) or
        !std.unicode.utf8ValidateSlice(root) or std.mem.indexOfAny(u8, root, "\x00\r\n") != null) return error.InvalidWorkspaceRoot;
    var segments = std.mem.tokenizeAny(u8, root, "/\\");
    while (segments.next()) |segment| {
        if (std.ascii.eqlIgnoreCase(segment, ".jj") or std.ascii.eqlIgnoreCase(segment, ".git")) return error.InvalidWorkspaceRoot;
    }
}

pub fn validateBaseRevision(revision: []const u8, git_enabled: bool) admission.AdmissionError!void {
    if (!git_enabled) {
        if (std.mem.eql(u8, revision, "@") or std.mem.eql(u8, revision, "@-")) return;
        if (revision.len != 0 and (all(revision, .hex) or all(revision, .change))) return;
        return error.InvalidBaseRevision;
    }
    if ((revision.len != 40 and revision.len != 64) or !all(revision, .hex)) return error.InvalidBaseRevision;
    for (revision) |char| if (char != '0') return;
    return error.InvalidBaseRevision;
}

fn all(text: []const u8, alphabet: enum { hex, change }) bool {
    for (text) |char| switch (alphabet) {
        .hex => if ((char < '0' or char > '9') and (char < 'a' or char > 'f')) return false,
        .change => if (char < 'k' or char > 'z') return false,
    };
    return true;
}

fn windowsAbsolute(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "\\\\") or
        (path.len >= 3 and std.ascii.isAlphabetic(path[0]) and path[1] == ':' and (path[2] == '/' or path[2] == '\\'));
}

/// Returns the lexical guest path. The provider owns filesystem isolation.
pub fn rootedAt(allocator: std.mem.Allocator, workdir: []const u8, input: []const u8) std.mem.Allocator.Error![]u8 {
    const windows = windowsAbsolute(workdir);
    if (!windows) return join(allocator, workdir, input, false);
    const root = try normalized(allocator, workdir);
    defer allocator.free(root);
    const path = try normalized(allocator, input);
    defer allocator.free(path);
    return join(allocator, root, path, true);
}

fn normalized(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error![]u8 {
    const copy = try allocator.dupe(u8, bytes);
    for (copy) |*byte| if (byte.* == '\\') {
        byte.* = '/';
    };
    return copy;
}

fn join(allocator: std.mem.Allocator, directory: []const u8, path: []const u8, windows: bool) std.mem.Allocator.Error![]u8 {
    if (std.mem.startsWith(u8, path, "/") or (windows and windowsAbsolute(path))) return allocator.dupe(u8, path);
    const trimmed = std.mem.trimEnd(u8, directory, "/");
    const root = if (trimmed.len == 0) "/" else trimmed;
    const drive = windows and root.len == 2 and std.ascii.isAlphabetic(root[0]) and root[1] == ':';
    var relative = path;
    while (std.mem.startsWith(u8, relative, "./")) relative = std.mem.trimStart(u8, relative[1..], "/");
    if (relative.len == 0 or std.mem.eql(u8, relative, ".")) {
        return if (drive) std.mem.concat(allocator, u8, &.{ root, "/" }) else allocator.dupe(u8, root);
    }
    const separator = if (std.mem.endsWith(u8, root, "/")) "" else "/";
    return std.mem.concat(allocator, u8, &.{ root, separator, relative });
}
