//! Read-only source handoff for a native provider using a sealed module closure.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const crypto = @import("../crypto.zig");
const descriptor = @import("descriptor.zig");
const files = @import("module_resolver_files.zig");
const model = @import("execution_snapshot_publish_model.zig");
const restore = @import("execution_snapshot_restore.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable || error{
    ExecutionChanged,
    BodyUnavailable,
    LoadGuardError,
    UnmeasuredLoadError,
};

pub const Expected = struct { name: []const u8, execution: [64]u8, manifest: artifact.Digest };

pub const Archive = struct {
    context: ?*anyopaque,
    /// Resolves the current grant for the exact named receipt, returning
    /// a borrowed, privately scoped snapshot reader.
    authorize: *const fn (?*anyopaque, Allocator, Io, Expected) Error!?restore.Restorer,
};

pub const Identity = struct {
    /// The original source label is part of the loader cache identity.
    path: []const u8,
    content: artifact.Digest,
};

pub const Span = struct { start: u32, end: u32 };
pub const Module = struct { identity: Identity, bytes: []const u8, compiled: []const u8, links: []const model.Link };

/// Borrowed until the owning closure is released. Original paths are labels
/// for verified source and grant no access to those paths on disk.
pub const Source = struct {
    context: *const anyopaque,

    pub fn entry(source: Source, io: Io) Error!Module {
        try io.checkCancel();
        const state: *const State = @ptrCast(@alignCast(source.context));
        return state.module(state.verified.entry_index);
    }

    /// Read the target of the exact measured static site. An importer must be
    /// reachable from the entry and match its cache identity.
    pub fn follow(source: Source, io: Io, importer: Identity, span: Span) Error!Module {
        try io.checkCancel();
        const state: *const State = @ptrCast(@alignCast(source.context));
        const from = state.index.get(importer.path) orelse return error.UnmeasuredLoadError;
        if (!state.reachable.isSet(from) or !state.verified.digests[from].eql(importer.content)) return error.UnmeasuredLoadError;
        const links = state.verified.modules[from].links;
        const position = std.sort.binarySearch(model.Link, links, span.start, compareStart) orelse return error.UnmeasuredLoadError;
        const link = links[position];
        if (link.end != span.end) return error.UnmeasuredLoadError;
        const target = state.index.get(link.target) orelse return error.LoadGuardError;
        return state.module(target);
    }
};

pub const Owned = struct {
    context: *anyopaque,
    execution: [64]u8,
    manifest: artifact.Digest,

    pub fn source(owned: *const Owned) Source {
        return .{ .context = owned.context };
    }

    pub fn deinit(owned: *Owned) void {
        const state: *State = @ptrCast(@alignCast(owned.context));
        const allocator = state.arena.child_allocator;
        state.arena.deinit();
        allocator.destroy(state);
        owned.* = undefined;
    }
};

/// Opens a verified retained source. Only its metadata is read before the
/// manifest receipt is matched. Dependencies are checked before source CAS.
pub fn open(archive: Archive, allocator: Allocator, io: Io, expected: Expected) Error!Owned {
    _ = crypto.parseDigest(&expected.execution) catch return error.ExecutionChanged;
    try io.checkCancel();
    const scope = (try archive.authorize(archive.context, allocator, io, expected)) orelse return error.ExecutionChanged;
    const state = try allocator.create(State);
    errdefer allocator.destroy(state);
    state.arena = .init(allocator);
    errdefer state.arena.deinit();
    const scratch = state.arena.allocator();
    const manifest = switch (try scope.reader.readManifest(scratch, &expected.execution)) {
        .ok => |verified| verified,
        .failure => return error.BodyUnavailable,
    };
    if (!manifest.address.eql(expected.manifest) or !std.mem.eql(u8, manifest.descriptor.name, expected.name))
        return error.ExecutionChanged;
    try verifyGuard(manifest.descriptor);
    try io.checkCancel();

    const archived_io = scope.reader.runtime.io;
    const locked = scope.lockfiles.measure(scope.lockfiles.context, scratch, archived_io) catch |err| return verificationError(err);
    if (!std.mem.eql(u8, &locked, manifest.lockfiles)) return error.BodyUnavailable;
    try io.checkCancel();
    state.verified = model.loadVerified(
        scratch,
        scope.reader.store,
        scope.reader.runtime,
        scope.reader.digest,
        expected.execution,
        manifest.descriptor,
        manifest.wire,
        scope.closure_limits,
    ) catch |err| return verificationError(err);
    const supplied = state.verified;
    scope.validator.verify(scope.validator.context, scratch, archived_io, supplied.descriptor, supplied.entry, supplied.modules) catch |err| return verificationError(err);
    try state.admitLinks(scratch, io);
    try io.checkCancel();
    return .{ .context = state, .execution = expected.execution, .manifest = manifest.address };
}

const State = struct {
    arena: std.heap.ArenaAllocator,
    verified: model.Verified,
    index: std.StringHashMapUnmanaged(usize),
    reachable: std.DynamicBitSetUnmanaged,

    fn module(state: *const State, offset: usize) Module {
        const value = state.verified.modules[offset];
        return .{
            .identity = .{ .path = value.path, .content = state.verified.digests[offset] },
            .bytes = value.bytes,
            .compiled = value.source,
            .links = value.links,
        };
    }

    fn admitLinks(state: *State, arena: Allocator, io: Io) Error!void {
        const approved = state.verified.modules;
        state.index = .empty;
        for (approved, 0..) |value, offset| {
            try io.checkCancel();
            if (value.path.len <= 1 or value.path[0] != '/' or !files.validRelative(value.path[1..])) return error.LoadGuardError;
            const item = try state.index.getOrPut(arena, value.path);
            if (item.found_existing) return error.LoadGuardError;
            item.value_ptr.* = offset;
            var previous_end: u32 = 0;
            for (value.links) |link| {
                if (link.start < previous_end or link.end <= link.start) return error.LoadGuardError;
                previous_end = link.end;
            }
        }
        state.reachable = try std.DynamicBitSetUnmanaged.initEmpty(arena, approved.len);
        const pending = try arena.alloc(usize, approved.len);
        defer arena.free(pending);
        pending[0] = state.verified.entry_index;
        state.reachable.set(pending[0]);
        var end: usize = 1;
        var next: usize = 0;
        while (next < end) : (next += 1) {
            try io.checkCancel();
            for (approved[pending[next]].links) |link| {
                const offset = state.index.get(link.target) orelse return error.LoadGuardError;
                if (state.reachable.isSet(offset)) continue;
                state.reachable.set(offset);
                pending[end] = offset;
                end += 1;
            }
        }
    }
};

fn compareStart(start: u32, link: model.Link) std.math.Order {
    return std.math.order(start, link.start);
}

fn verifyGuard(entry: descriptor.Descriptor) Error!void {
    if (entry.body_kind != .Module) return;
    const body = descriptor.field(entry.value, "body") orelse return error.BodyUnavailable;
    if (descriptor.field(body, "hostImports")) |imports| {
        if (imports.array.items.len != 0) return error.UnmeasuredLoadError;
    }
    if (descriptor.field(body, "imports")) |imports| for (imports.array.items) |item| {
        if (descriptor.field(item, "computed") != null) return error.LoadGuardError;
        if (descriptor.field(item, "contentDigest") == null) return error.UnmeasuredLoadError;
    };
}

fn verificationError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |native| native,
        else => error.BodyUnavailable,
    };
}

test {
    _ = @import("executable_source_conformance.zig");
}
