//! Portable migration inventory, planning and failure contracts.
const std = @import("std");
const resource = @import("../capability/resource.zig");

pub const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || std.Io.Cancelable || error{
    RunStateBlocked,
    UnsafeBlocked,
    ApplyInProgress,
    NoVcs,
    CheckpointFailed,
    VerifyFailed,
    AgentFailed,
    Io,
    UnsupportedProject,
    InvalidLayout,
    StalePlan,
    NoSandbox,
};

pub const error_tag = "@smthrs/migrate/MigrateError";

pub fn code(failure: Error) ?[]const u8 {
    return switch (failure) {
        error.OutOfMemory, error.Canceled => null,
        error.RunStateBlocked => "run-state-blocked",
        error.UnsafeBlocked => "unsafe-blocked",
        error.ApplyInProgress => "apply-in-progress",
        error.NoVcs => "no-vcs",
        error.CheckpointFailed => "checkpoint-failed",
        error.VerifyFailed => "verify-failed",
        error.AgentFailed => "agent-failed",
        error.Io => "io",
        error.UnsupportedProject => "unsupported-project",
        error.InvalidLayout => "invalid-layout",
        error.StalePlan => "stale-plan",
        error.NoSandbox => "no-sandbox",
    };
}

pub const ManifestField = enum {
    dependencies,
    devDependencies,
    peerDependencies,
    optionalDependencies,
    overrides,
    resolutions,
};

pub const OldPackage = struct {
    name: []const u8,
    version: []const u8,
    field: ManifestField,
    reason: enum { @"old-name", @"old-scope", @"deleted-package", @"old-version" },
};

pub const CompanionPackage = struct { name: []const u8, version: []const u8, field: ManifestField };
pub const Script = struct { name: []const u8, command: []const u8 };

pub const Manifest = struct {
    path: []const u8,
    kind: enum { root, @"workspace-member", smithers, @"workflow-adjacent" },
    name: ?[]const u8 = null,
    package_manager: ?[]const u8 = null,
    workspaces: []const []const u8 = &.{},
    old_packages: []const OldPackage = &.{},
    companions: []const CompanionPackage = &.{},
    scripts: []const Script = &.{},
};

pub const SpecifierContext = struct {
    local_facade: bool = false,
    old_scoped: []const []const u8 = &.{},
};

pub const WorkflowApi = enum { smthrs, @"smithers-orchestrator", foreign, flows, unknown };
pub const Workflow = struct { path: []const u8, api: WorkflowApi };
pub const Import = struct {
    file: []const u8,
    specifier: []const u8,
    kind: enum { old, foreign, mdx, relative },
};
pub const Integration = struct { file: []const u8, name: []const u8 };

/// Facts that a host syntax analyzer established at a source location.
pub const Occurrence = struct {
    construct: []const u8,
    file: []const u8,
    line: u32,
    mapping: ?Mapping = null,
};

pub const Class = enum { automatic, guided, unsafe };
pub const Mapping = struct {
    class: Class,
    target: ?[]const u8 = null,
    rule: []const u8,
    reason: ?[]const u8 = null,
};

pub const Note = struct {
    construct: []const u8,
    reason: []const u8,
    file: []const u8,
    line: u32,
    suggestion: []const u8,
};

pub const Project = struct {
    files: []const []const u8 = &.{},
    manifests: []const Manifest = &.{},
    tsconfigs: []const []const u8 = &.{},
    workflows: []const Workflow = &.{},
    imports: []const Import = &.{},
    components: []const []const u8 = &.{},
    libraries: []const []const u8 = &.{},
    prompts: []const []const u8 = &.{},
    integrations: []const Integration = &.{},
    config_files: []const []const u8 = &.{},
    scripts: []const []const u8 = &.{},
    inventory: []const Occurrence = &.{},
    configured_test: ?[]const u8 = null,
    config_path: ?[]const u8 = null,
    package_manager: ?[]const u8 = null,
};

pub fn validateText(value: []const u8) Error!void {
    if (!std.unicode.utf8ValidateSlice(value) or std.mem.findScalar(u8, value, 0) != null) {
        return error.InvalidLayout;
    }
}

pub fn validatePath(path: []const u8) Error!void {
    try validateText(path);
    if (path.len == 0 or std.mem.findScalar(u8, path, '\\') != null) return error.InvalidLayout;
    if (path.len > 1 and std.ascii.isAlphabetic(path[0]) and path[1] == ':') return error.InvalidLayout;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |part| {
        if (part.len == 0 or equal(part, ".") or equal(part, "..")) return error.InvalidLayout;
    }
}

pub fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

pub fn less(_: void, left: []const u8, right: []const u8) bool {
    return resource.utf16Order(left, right) == .lt;
}

pub fn copyOpt(allocator: Allocator, value: ?[]const u8) Allocator.Error!?[]const u8 {
    return if (value) |text| try allocator.dupe(u8, text) else null;
}

pub fn own(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn release(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}
