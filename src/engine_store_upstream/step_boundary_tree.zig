//! Whole-tree comparison for a trusted sandbox controller's frozen views
//! and ordered, mediated filesystem transcript. This module emits coverage
//! facts. Isolation and a fenced copy-back are separate runtime obligations.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const files = @import("../plan/file_set.zig");
const boundary = @import("action_boundary.zig");
const provenance = @import("provenance.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const no_patterns: []const []const u8 = &.{};
pub const Error = snapshot.Error || keys.KeyDerivationError || files.Error || error{
    InvalidDeclaration,
    UnsupportedTreeShape,
    IncompleteTranscript,
    TranscriptLimit,
};

pub const View = snapshot.View;
pub const Scope = snapshot.Scope;
pub const Snapshot = snapshot.Snapshot;
pub const testing = @import("step_boundary_tree_conformance.zig");

pub const FileWrite = struct { path: []const u8, digest: [32]u8, size: usize };
pub const Event = union(enum) {
    /// Null means a file read was attempted and returned NotFound.
    read: struct { path: []const u8, digest: ?[32]u8 },
    presence: struct { path: []const u8, observation: enum { absent, present } },
    /// Root is the empty string. Entries are the observed direct names in
    /// UTF-16 order, including stable directory scaffolding.
    list: struct { path: []const u8, entries: []const []const u8 },
    write: FileWrite,
    remove: []const u8,
};

pub const Transcript = struct { scope: Scope, events: []const Event };

pub const Limits = struct {
    entries: usize = 4096,
    events: usize = 32_768,
    transcript_path_bytes: usize = 4 * 1024 * 1024,
    comparison_work: usize = 1_000_000,
    /// The only modes the mediated write protocol can assign to a new file.
    create_mode: enum { private, ordinary } = .private,

    fn validate(limits: Limits) Error!void {
        if (limits.entries > 4096 or limits.events > 65_536 or limits.transcript_path_bytes > 8 * 1024 * 1024 or
            limits.comparison_work > 4_000_000) return error.TranscriptLimit;
    }

    fn mode(limits: Limits) u9 {
        return if (limits.create_mode == .private) 0o600 else 0o644;
    }
};

pub const Change = struct { path: []const u8, before: ?[32]u8, after: ?[32]u8 };
pub const Violation = struct {
    kind: enum { @"undeclared-read", @"undeclared-write" },
    path: []const u8,
};
pub const Read = struct { path: []const u8, digest: [32]u8 };

pub const Assessment = struct {
    arena: std.heap.ArenaAllocator,
    scope: Scope,
    root: snapshot.Identity,
    base_revision: keys.StoredKey,
    post_revision: keys.StoredKey,
    bundle_identity: keys.StoredKey,
    /// On hard invalidation, this commits only observed output digests.
    decision_identity: keys.StoredKey,
    seed: enum { declared_only, wider },
    declared_reads: enum { matched, drifted },
    decision: enum { accepted, expected_deviation, undeclared_read, undeclared_write },
    /// Changes are relative to the private seed. A blind output absent from
    /// the seed does not establish that the destination was absent.
    changes: []const Change,
    missing_outputs: []const []const u8,
    surviving_removals: []const []const u8,
    touched: []const []const u8,
    inputs: []const Read,
    violations: []const Violation,

    pub fn deinit(assessment: *Assessment) void {
        assessment.arena.deinit();
        assessment.* = undefined;
    }
};

/// Replays the supplied operation order and checks every read observation and
/// the entire final private tree. The controller must obtain its transcript
/// from the sole guest filesystem capability and seal it before the after
/// capture. An assessment cannot certify that something omitted from the
/// transcript never happened, so it cannot by itself set either cache flag.
pub fn assess(
    allocator: Allocator,
    io: Io,
    digest: crypto.Digest,
    before: Snapshot,
    after: Snapshot,
    descriptor: boundary.Descriptor,
    trace: Transcript,
    limits: Limits,
) Error!Assessment {
    try limits.validate();
    if (!before.scope.valid() or before.phase != .before or after.phase != .after or !std.meta.eql(before.scope, after.scope) or
        !std.meta.eql(before.scope, trace.scope) or !std.meta.eql(before.root, after.root)) return error.InvalidScope;
    if (trace.events.len > limits.events or before.entries.len > limits.entries or after.entries.len > limits.entries) return error.TranscriptLimit;
    try validateDeclaration(descriptor, limits.entries);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    const owner = arena.allocator();
    var recorder: Recorder = .{
        .owner = owner,
        .allocator = scratch,
        .backing = allocator,
        .io = io,
        .limits = limits,
        .path_remaining = limits.transcript_path_bytes,
        .work_remaining = limits.comparison_work,
    };
    try recorder.seed(before.entries, descriptor);
    const seed_wider = try recorder.widerSeed(before.entries, descriptor);
    const read_matches = recorder.declaredMatches(descriptor.reads);
    for (trace.events) |event| try recorder.accept(event);
    try recorder.verifyLast(after.entries);
    const changed = try changes(owner, before.entries, after.entries);

    var combined: std.ArrayList(Violation) = .empty;
    var witnessed_reads: std.StringHashMapUnmanaged(void) = .empty;
    for (recorder.base_reads.keys()) |path| try recordRead(owner, scratch, &combined, &witnessed_reads, path);
    for (changed) |change| {
        if (!try recorder.declaredWrite(descriptor, change.path))
            try combined.append(owner, .{ .kind = .@"undeclared-write", .path = change.path });
    }
    for (recorder.other_reads.keys()) |path| try recordRead(owner, scratch, &combined, &witnessed_reads, path);

    const decision: @FieldType(Assessment, "decision") = if (combined.items.len == 0)
        .accepted
    else if (descriptor.mode == .expected)
        .expected_deviation
    else if (witnessed_reads.count() != 0)
        .undeclared_read
    else
        .undeclared_write;
    const bundle = try bundleIdentity(scratch, digest, changed, .full);
    const decision_identity = switch (decision) {
        .undeclared_read, .undeclared_write => try bundleIdentity(scratch, digest, changed, .outputs_only),
        .accepted, .expected_deviation => bundle,
    };
    const touched = try owner.alloc([]const u8, recorder.produced.count());
    for (touched, recorder.produced.keys()) |*out, path| out.* = try owner.dupe(u8, path);
    return .{
        .arena = arena,
        .scope = before.scope,
        .root = before.root,
        .base_revision = try revision(scratch, digest, before.entries),
        .post_revision = try revision(scratch, digest, after.entries),
        .bundle_identity = bundle,
        .decision_identity = decision_identity,
        .seed = if (seed_wider) .wider else .declared_only,
        .declared_reads = if (read_matches) .matched else .drifted,
        .decision = decision,
        .changes = changed,
        .missing_outputs = try recorder.outputObligations(descriptor, .writes),
        .surviving_removals = try recorder.outputObligations(descriptor, .removals),
        .touched = touched,
        .inputs = try recorder.inputs.toOwnedSlice(owner),
        .violations = try combined.toOwnedSlice(owner),
    };
}

const Node = @FieldType(snapshot.Entry, "node");
const Recorder = struct {
    owner: Allocator,
    allocator: Allocator,
    backing: Allocator,
    io: Io,
    limits: Limits,
    path_remaining: usize,
    work_remaining: usize,
    live: std.StringHashMapUnmanaged(Node) = .empty,
    declared: std.StringHashMapUnmanaged(void) = .empty,
    removals: std.StringHashMapUnmanaged(void) = .empty,
    initial: std.StringHashMapUnmanaged(void) = .empty,
    spellings: std.StringHashMapUnmanaged([]const u8) = .empty,
    produced: std.StringArrayHashMapUnmanaged(void) = .empty,
    base_reads: std.StringArrayHashMapUnmanaged(void) = .empty,
    other_reads: std.StringArrayHashMapUnmanaged(void) = .empty,
    inputs: std.ArrayList(Read) = .empty,

    fn seed(recorder: *Recorder, entries: []const snapshot.Entry, descriptor: boundary.Descriptor) Error!void {
        for (descriptor.reads) |item| try recorder.declared.put(recorder.allocator, item.path, {});
        for (descriptor.removes) |name| try recorder.removals.put(recorder.allocator, name, {});
        try validateSorted(entries);
        for (entries) |entry| {
            try recorder.spelling(entry.path);
            try recorder.parentExists(entry.path);
            try recorder.live.put(recorder.allocator, entry.path, entry.node);
            if (entry.node == .file) try recorder.initial.put(recorder.allocator, entry.path, {});
        }
    }

    fn widerSeed(recorder: *Recorder, entries: []const snapshot.Entry, descriptor: boundary.Descriptor) Error!bool {
        for (entries) |entry| switch (entry.node) {
            .file => if (!recorder.declared.contains(entry.path) and !recorder.removals.contains(entry.path)) return true,
            .directory => {
                // File paths and explicit tree declarations are enough to
                // derive their fixed parent scaffolding without host state.
                if (!try scaffold(recorder, descriptor, entry.path)) return true;
            },
        };
        return false;
    }

    fn scaffold(recorder: *Recorder, descriptor: boundary.Descriptor, path: []const u8) Error!bool {
        for (descriptor.reads) |item| {
            try recorder.spendWork();
            if (below(path, item.path)) return true;
        }
        for (descriptor.removes) |item| {
            try recorder.spendWork();
            if (below(path, item)) return true;
        }
        for (descriptor.writes) |entry| {
            try recorder.spendWork();
            switch (entry) {
                .path => |item| if (below(path, item)) return true,
                .tree_artifact => |item| if (std.mem.eql(u8, item, path) or below(path, item)) return true,
                .glob => {},
            }
        }
        return false;
    }

    fn declaredMatches(recorder: *const Recorder, declared: []const boundary.Read) bool {
        for (declared) |read| {
            const current = recorder.live.get(read.path);
            const measured = if (current) |node| switch (node) {
                .file => |file| std.fmt.bytesToHex(file.digest, .lower),
                .directory => return false,
            } else {
                if (!std.mem.eql(u8, "absent", read.digest)) return false;
                continue;
            };
            if (!std.mem.eql(u8, &measured, read.digest)) return false;
        }
        return true;
    }

    fn accept(recorder: *Recorder, event: Event) Error!void {
        try recorder.io.checkCancel();
        try recorder.spendWork();
        switch (event) {
            .read => |observed| {
                try recorder.checkPath(observed.path, false);
                const current = recorder.live.get(observed.path);
                const digest: ?[32]u8 = if (current) |entry| switch (entry) {
                    .file => |file| file.digest,
                    .directory => return error.UnsupportedTreeShape,
                } else null;
                if (!sameDigest(digest, observed.digest)) return error.IncompleteTranscript;
                if (digest) |content| {
                    try recorder.inputs.append(recorder.owner, .{ .path = try recorder.owner.dupe(u8, observed.path), .digest = content });
                    if (recorder.initial.contains(observed.path) and !recorder.declared.contains(observed.path))
                        try recorder.base_reads.put(recorder.allocator, observed.path, {});
                }
                try recorder.observe(observed.path);
            },
            .presence => |observed| {
                try recorder.checkPath(observed.path, true);
                const current = recorder.live.get(observed.path);
                if ((observed.path.len == 0 or current != null) != (observed.observation == .present)) return error.IncompleteTranscript;
                if (current) |entry| switch (entry) {
                    .file => try recorder.observe(observed.path),
                    .directory => try recorder.expose(observed.path, null),
                };
            },
            .list => |observed| {
                try recorder.checkPath(observed.path, true);
                if (observed.path.len != 0 and (recorder.live.get(observed.path) orelse return error.IncompleteTranscript) != .directory)
                    return error.IncompleteTranscript;
                if (observed.entries.len > recorder.limits.entries) return error.TranscriptLimit;
                for (observed.entries) |name| {
                    if (!snapshot.validName(name) or std.mem.indexOfScalar(u8, name, '/') != null) return error.IncompleteTranscript;
                    try recorder.spendPath(name);
                }
                try recorder.expose(observed.path, observed.entries);
            },
            .write => |written| {
                try recorder.checkPath(written.path, false);
                try recorder.parentExists(written.path);
                if (written.size > 16 * 1024 * 1024) return error.TranscriptLimit;
                const current = recorder.live.get(written.path);
                const mode = if (current) |node| switch (node) {
                    .file => |value| value.mode,
                    .directory => return error.UnsupportedTreeShape,
                } else recorder.limits.mode();
                if (current == null and recorder.live.count() == recorder.limits.entries) return error.TranscriptLimit;
                try recorder.touched(written.path);
                try recorder.live.put(recorder.allocator, written.path, .{ .file = .{ .digest = written.digest, .size = written.size, .mode = mode } });
            },
            .remove => |removed| {
                try recorder.checkPath(removed, false);
                if (recorder.live.get(removed)) |node| if (node == .directory) return error.UnsupportedTreeShape;
                try recorder.touched(removed);
                _ = recorder.live.remove(removed);
            },
        }
    }

    fn observe(recorder: *Recorder, path_value: []const u8) Error!void {
        if (!recorder.produced.contains(path_value) and !recorder.declared.contains(path_value))
            try recorder.other_reads.put(recorder.allocator, path_value, {});
    }

    fn touched(recorder: *Recorder, path_value: []const u8) Error!void {
        if (!recorder.produced.contains(path_value) and recorder.produced.count() == recorder.limits.entries)
            return error.TranscriptLimit;
        try recorder.produced.put(recorder.allocator, path_value, {});
    }

    fn expose(recorder: *Recorder, directory: []const u8, observed: ?[]const []const u8) Error!void {
        var scratch: std.heap.ArenaAllocator = .init(recorder.backing);
        defer scratch.deinit();
        const visit = scratch.allocator();
        var names: std.ArrayList([]const u8) = .empty;
        var reads: std.ArrayList([]const u8) = .empty;
        var iter = recorder.live.iterator();
        while (iter.next()) |entry| {
            try recorder.spendWork();
            const path_value = entry.key_ptr.*;
            if (directory.len != 0 and !below(directory, path_value)) continue;
            if (entry.value_ptr.* == .file) try reads.append(visit, path_value);
            if (observed != null) {
                const parent = std.fs.path.dirnamePosix(path_value) orelse "";
                if (std.mem.eql(u8, parent, directory)) try names.append(visit, std.fs.path.basenamePosix(path_value));
            }
        }
        if (observed) |expected| {
            std.mem.sortUnstable([]const u8, names.items, {}, less);
            if (expected.len != names.items.len) return error.IncompleteTranscript;
            for (names.items, expected) |actual, named| if (!std.mem.eql(u8, actual, named)) return error.IncompleteTranscript;
        }
        std.mem.sortUnstable([]const u8, reads.items, {}, less);
        for (reads.items) |path_value| try recorder.observe(path_value);
    }

    fn verifyLast(recorder: *const Recorder, entries: []const snapshot.Entry) Error!void {
        try validateSorted(entries);
        if (entries.len != recorder.live.count()) return error.IncompleteTranscript;
        for (entries) |entry| {
            const observed = recorder.live.get(entry.path) orelse return error.IncompleteTranscript;
            if (!std.meta.eql(observed, entry.node)) return error.IncompleteTranscript;
        }
    }

    fn checkPath(recorder: *Recorder, name: []const u8, allow_root: bool) Error!void {
        if (allow_root and name.len == 0) return;
        if (!snapshot.validName(name)) return error.UnsafeTreeEntry;
        try recorder.spendPath(name);
        try recorder.spelling(name);
    }

    fn spendPath(recorder: *Recorder, name: []const u8) Error!void {
        if (name.len > recorder.path_remaining) return error.TranscriptLimit;
        recorder.path_remaining -= name.len;
    }

    fn spelling(recorder: *Recorder, name: []const u8) Error!void {
        var folded: [4096]u8 = undefined;
        const normalized = std.ascii.lowerString(folded[0..name.len], name);
        const slot = try recorder.spellings.getOrPut(recorder.allocator, normalized);
        if (slot.found_existing) {
            if (!std.mem.eql(u8, name, slot.value_ptr.*)) return error.UnsafeTreeEntry;
        } else {
            slot.key_ptr.* = try recorder.allocator.dupe(u8, normalized);
            slot.value_ptr.* = name;
        }
    }

    fn spendWork(recorder: *Recorder) Error!void {
        if (recorder.work_remaining == 0) return error.TranscriptLimit;
        recorder.work_remaining -= 1;
    }

    fn parentExists(recorder: *const Recorder, path_value: []const u8) Error!void {
        const parent = std.fs.path.dirnamePosix(path_value) orelse return;
        if ((recorder.live.get(parent) orelse return error.UnsupportedTreeShape) != .directory) return error.UnsupportedTreeShape;
    }

    fn declaredWrite(recorder: *Recorder, descriptor: boundary.Descriptor, path_value: []const u8) Error!bool {
        if (recorder.removals.contains(path_value)) return true;
        for (descriptor.writes) |entry| {
            try recorder.spendWork();
            switch (entry) {
                .path => |name| if (std.mem.eql(u8, name, path_value)) return true,
                .tree_artifact => |tree| if (std.mem.eql(u8, tree, path_value) or below(tree, path_value)) return true,
                .glob => |glob| {
                    for (glob.exclude orelse no_patterns) |omit| {
                        try recorder.spendWork();
                        if (try files.matchPattern(recorder.backing, omit, path_value, false)) break;
                    } else {
                        for (glob.include) |pattern| {
                            try recorder.spendWork();
                            if (try files.matchPattern(recorder.backing, pattern, path_value, false)) return true;
                        }
                    }
                },
            }
        }
        return false;
    }

    fn outputObligations(recorder: *const Recorder, descriptor: boundary.Descriptor, group: enum { writes, removals }) Error![]const []const u8 {
        var filtered: std.StringHashMapUnmanaged(void) = .empty;
        switch (group) {
            .writes => for (descriptor.writes) |entry| {
                if (entry != .path or recorder.removals.contains(entry.path)) continue;
                const found = recorder.live.get(entry.path);
                if (found == null or found.? != .file) try filtered.put(recorder.allocator, entry.path, {});
            },
            .removals => for (descriptor.removes) |name| {
                if (recorder.live.contains(name)) try filtered.put(recorder.allocator, name, {});
            },
        }
        const result = try recorder.owner.alloc([]const u8, filtered.count());
        var iter = filtered.keyIterator();
        for (result) |*name| {
            const entry = iter.next() orelse return error.IncompleteTranscript;
            name.* = try recorder.owner.dupe(u8, entry.*);
        }
        std.mem.sortUnstable([]const u8, result, {}, less);
        return result;
    }
};

fn validateDeclaration(descriptor: boundary.Descriptor, limit: usize) Error!void {
    if (descriptor.reads.len > limit or descriptor.writes.len > limit or descriptor.removes.len > limit or
        !boundary.validDescriptor(descriptor, .ascii)) return error.InvalidDeclaration;
    for (descriptor.reads) |read| if (!snapshot.validName(read.path)) return error.InvalidDeclaration;
    for (descriptor.writes) |write| switch (write) {
        .path, .tree_artifact => |path| if (!snapshot.validName(path)) return error.InvalidDeclaration,
        .glob => |glob| {
            if (glob.include.len > limit or (glob.exclude orelse no_patterns).len > limit) return error.InvalidDeclaration;
            for (glob.include) |pattern| if (!snapshot.validName(pattern)) return error.InvalidDeclaration;
            for (glob.exclude orelse no_patterns) |pattern| if (!snapshot.validName(pattern)) return error.InvalidDeclaration;
        },
    };
    for (descriptor.removes) |path| if (!snapshot.validName(path)) return error.InvalidDeclaration;
}

fn validateSorted(entries: []const snapshot.Entry) Error!void {
    var previous: ?[]const u8 = null;
    for (entries) |entry| {
        if (!snapshot.validName(entry.path)) return error.UnsafeTreeEntry;
        if (previous) |last| if (!less({}, last, entry.path)) return error.UnsafeTreeEntry;
        previous = entry.path;
    }
}

fn changes(allocator: Allocator, before: []const snapshot.Entry, after: []const snapshot.Entry) Error![]const Change {
    var changeset: std.ArrayList(Change) = .empty;
    var left: usize = 0;
    var right: usize = 0;
    while (left < before.len or right < after.len) {
        const order = if (left == before.len) .gt else if (right == after.len) .lt else std.mem.order(u8, before[left].path, after[right].path);
        const old = if (order != .gt) before[left] else null;
        const new = if (order != .lt) after[right] else null;
        if (old != null) left += 1;
        if (new != null) right += 1;
        if (old) |entry| if (entry.node == .directory) continue;
        if (new) |entry| if (entry.node == .directory) continue;
        const previous = if (old) |entry| entry.node.file.digest else null;
        const next = if (new) |entry| entry.node.file.digest else null;
        if (sameDigest(previous, next)) continue;
        const name = if (old) |entry| entry.path else new.?.path;
        try changeset.append(allocator, .{ .path = try allocator.dupe(u8, name), .before = previous, .after = next });
    }
    return changeset.toOwnedSlice(allocator);
}

fn recordRead(owner: Allocator, scratch: Allocator, violations: *std.ArrayList(Violation), checked: *std.StringHashMapUnmanaged(void), path: []const u8) Error!void {
    const slot = try checked.getOrPut(scratch, path);
    if (!slot.found_existing) try violations.append(owner, .{ .kind = .@"undeclared-read", .path = try owner.dupe(u8, path) });
}

fn revision(allocator: Allocator, digest: crypto.Digest, entries: []const snapshot.Entry) Error!keys.StoredKey {
    var encoded: std.json.Array = .init(allocator);
    for (entries) |entry| if (entry.node == .file) {
        try encoded.append(try provenance.object(allocator, &.{
            .{ "path", .{ .string = entry.path } }, .{ "digest", try digestValue(allocator, entry.node.file.digest) },
        }));
    };
    const material = try provenance.object(allocator, &.{
        .{ "kind", .{ .string = "workspace-revision" } }, .{ "entries", .{ .array = encoded } },
    });
    return keys.deriveKey(allocator, digest, material);
}

fn bundleIdentity(allocator: Allocator, digest: crypto.Digest, changed: []const Change, mode: enum { full, outputs_only }) Error!keys.StoredKey {
    var encoded: std.json.Array = .init(allocator);
    for (changed) |change| try encoded.append(try provenance.object(allocator, &.{
        .{ "path", .{ .string = change.path } },
        .{ "before", try digestValue(allocator, if (mode == .full) change.before else null) },
        .{ "after", try digestValue(allocator, change.after) },
    }));
    const material = try provenance.object(allocator, &.{
        .{ "kind", .{ .string = "bundle-identity" } }, .{ "entries", .{ .array = encoded } },
    });
    return keys.deriveKey(allocator, digest, material);
}

fn digestValue(allocator: Allocator, value: ?[32]u8) Allocator.Error!Json {
    return if (value) |digest| .{ .string = try allocator.dupe(u8, &std.fmt.bytesToHex(digest, .lower)) } else .null;
}

fn sameDigest(a: ?[32]u8, b: ?[32]u8) bool {
    return if (a) |left| if (b) |right| std.mem.eql(u8, &left, &right) else false else b == null;
}

fn below(parent: []const u8, child: []const u8) bool {
    return child.len > parent.len and child[parent.len] == '/' and std.mem.startsWith(u8, child, parent);
}

fn less(_: void, a: []const u8, b: []const u8) bool {
    return canonical.utf16LessThan(a, b);
}
