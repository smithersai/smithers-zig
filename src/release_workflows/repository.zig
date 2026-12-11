//! Read-only release anchors and affected landing proof.
const std = @import("std");
const common = @import("common.zig");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const semver = @import("version.zig");
const Error = common.ReleaseError;
const Allocator = std.mem.Allocator;
const Text = []const u8;
pub const Digest = [32]u8;

pub const Phase = enum { prepare, publish };
pub const ReleaseInput = struct {
    version: Text,
    from: Text = "auto",
    phase: Phase = .prepare,
    dry_run: bool = true,
    content_artifact: Text = "",
    require_content_approval: bool = true,
    provenance: bool = true,
};

pub const Snapshot = struct { head: Text, branch: Text, dirty: bool, current_version: Text };
pub const Repository = struct {
    context: ?*anyopaque,
    snapshot: *const fn (?*anyopaque, Allocator, std.Io) Error!Snapshot,
    resolve_ref: *const fn (?*anyopaque, Allocator, std.Io, Text) Error!?Text,
    is_ancestor: *const fn (?*anyopaque, std.Io, Text, Text) Error!bool,
};

pub const RegistryHistory = struct {
    context: ?*anyopaque,
    /// The last version served for the `smthrs` package.
    last_published: *const fn (?*anyopaque, Allocator, std.Io) Error!?Text,
};

pub const Evidence = struct {
    arena: std.heap.ArenaAllocator,
    version: Text,
    current_version: Text,
    source_sha: Text,
    from_ref: Text,
    from_sha: Text,
    phase: Phase,
    preview: bool,

    pub fn deinit(evidence: *Evidence) void {
        evidence.arena.deinit();
        evidence.* = undefined;
    }
};

pub fn collect(allocator: Allocator, io: std.Io, repo: Repository, history: RegistryHistory, input: ReleaseInput) Error!Evidence {
    try io.checkCancel();
    _ = try semver.Version.parse(input.version);
    if (!validRef(input.from)) return error.InvalidReleaseInput;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const snapshot = try repo.snapshot(repo.context, owned, io);
    if (!common.revision(snapshot.head)) return error.SourceUnavailable;
    _ = semver.Version.parse(snapshot.current_version) catch return error.SourceUnavailable;
    if (input.phase == .publish) {
        if (!common.equal(snapshot.branch, "main")) return error.BranchRequired;
        if (snapshot.dirty) return error.DirtySource;
        if (!common.equal(snapshot.current_version, input.version)) return error.VersionNotPrepared;
    }
    // Detach host strings before calling another reader, which may reuse its buffer.
    const head = try owned.dupe(u8, snapshot.head);
    const current = try owned.dupe(u8, snapshot.current_version);
    const version = try owned.dupe(u8, input.version);
    const from_ref = if (common.equal(input.from, "auto")) discover: {
        const published = (try history.last_published(history.context, owned, io)) orelse return error.RegistryUnavailable;
        _ = semver.Version.parse(published) catch return error.RegistryUnavailable;
        break :discover try std.fmt.allocPrint(owned, "v{s}", .{published});
    } else try owned.dupe(u8, input.from);
    const resolved = (try repo.resolve_ref(repo.context, owned, io, from_ref)) orelse return error.SourceUnavailable;
    if (!common.revision(resolved)) return error.SourceUnavailable;
    const from_sha = try owned.dupe(u8, resolved);
    if (!try repo.is_ancestor(repo.context, io, from_sha, head)) return error.ReleaseAnchorNotAncestor;
    return .{
        .arena = arena,
        .version = version,
        .current_version = current,
        .source_sha = head,
        .from_ref = from_ref,
        .from_sha = from_sha,
        .phase = input.phase,
        .preview = input.dry_run,
    };
}

fn validRef(ref: Text) bool {
    if (ref.len == 0 or ref.len > 256 or ref[0] == '-' or ref[0] == '/' or std.mem.find(u8, ref, "..") != null) return false;
    for (ref) |byte| switch (byte) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '_', '-', '/', '@' => {},
        else => return false,
    };
    return true;
}

pub const Kind = enum { file, symlink };
pub const Node = struct { kind: Kind, executable: bool = false, digest: Digest };
pub const Change = struct { path: Text, before: ?Node, after: ?Node };

/// This native proof binds each changed repository path, entry type, mode and
/// content or link-target digest. Input order cannot alter its identity.
pub fn hashChanges(allocator: Allocator, digest: crypto.Digest, changes: []const Change) Error!Digest {
    if (changes.len > 20_000) return error.SourceUnavailable;
    const sorted = try allocator.dupe(Change, changes);
    defer allocator.free(sorted);
    for (changes) |change| {
        if (!safeRelative(change.path) or (change.before == null and change.after == null)) return error.SourceUnavailable;
    }
    std.mem.sort(Change, sorted, {}, changesLess);
    for (sorted, 0..) |change, index| {
        if (index != 0 and common.equal(change.path, sorted[index - 1].path)) return error.SourceUnavailable;
    }
    const bytes = try std.json.Stringify.valueAlloc(allocator, sorted, .{ .emit_strings_as_arrays = true });
    defer allocator.free(bytes);
    return digest.hash(bytes) catch return error.SourceUnavailable;
}

pub const AffectedSource = struct {
    context: ?*anyopaque,
    /// A snapshot hash of the exact diff at base/head, with no repository writes.
    diff: *const fn (?*anyopaque, std.Io, ?Text, Text) Error!Digest,
};

pub const Counts = struct { targets: u32 = 0, files: u32 = 0, shared_failures: u32 = 0 };
pub const AffectedReceipt = struct {
    version: u32 = 1,
    status: enum { passed, incomplete, refused },
    base: ?Text,
    head: Text,
    diff: ?Digest = null,
    stage: ?Text = null,
    proven: Counts = .{},
    regressions: bool = false,
};

pub const AffectedOutcome = union(enum) {
    passed: Counts,
    refused,
    incomplete: struct { reason: enum { receipt_unreadable, main_advanced, source_changed, gate_incomplete }, proven: Counts = .{} },
};

/// Verify without rerunning the gate. A proven regression fences the change
/// even if main has advanced. Unproven evidence remains visibly incomplete.
pub fn checkAffected(io: std.Io, source: AffectedSource, receipt: ?AffectedReceipt, base: ?Text, head: Text) std.Io.Cancelable!AffectedOutcome {
    try io.checkCancel();
    const proof = receipt orelse return .{ .incomplete = .{ .reason = .receipt_unreadable } };
    if (proof.status == .refused or proof.regressions) return .refused;
    if (proof.version != 1 or !optionalRevision(proof.base) or !common.revision(proof.head) or !optionalRevision(base) or !common.revision(head)) {
        return .{ .incomplete = .{ .reason = .receipt_unreadable, .proven = proof.proven } };
    }
    if (!sameOptional(proof.base, base)) return .{ .incomplete = .{ .reason = .main_advanced, .proven = proof.proven } };
    if (proof.diff) |known| {
        const current = source.diff(source.context, io, base, head) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            else => return .{ .incomplete = .{ .reason = .receipt_unreadable, .proven = proof.proven } },
        };
        if (!std.mem.eql(u8, &known, &current)) return .{ .incomplete = .{ .reason = .source_changed, .proven = proof.proven } };
    } else if (!common.equal(proof.head, head)) {
        return .{ .incomplete = .{ .reason = .source_changed, .proven = proof.proven } };
    }
    if (proof.status == .incomplete) {
        const stage = proof.stage orelse return .{ .incomplete = .{ .reason = .receipt_unreadable, .proven = proof.proven } };
        if (!validStage(stage)) return .{ .incomplete = .{ .reason = .receipt_unreadable, .proven = proof.proven } };
        return .{ .incomplete = .{ .reason = .gate_incomplete, .proven = proof.proven } };
    }
    if (proof.diff == null) return .{ .incomplete = .{ .reason = .receipt_unreadable, .proven = proof.proven } };
    return .{ .passed = proof.proven };
}

fn optionalRevision(value: ?Text) bool {
    return if (value) |present| common.revision(present) else true;
}

fn sameOptional(left: ?Text, right: ?Text) bool {
    if (left) |a| return if (right) |b| common.equal(a, b) else false;
    return right == null;
}

fn validStage(stage: Text) bool {
    if (stage.len == 0 or stage.len > 128 or !std.ascii.isLower(stage[0])) return false;
    for (stage[1..]) |byte| if (!std.ascii.isLower(byte) and !std.ascii.isDigit(byte) and byte != '-') return false;
    return true;
}

pub fn safeRelative(path: Text) bool {
    if (!common.text(path, 4096) or std.mem.findAny(u8, path, "\\:") != null) return false;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |part| {
        if (part.len == 0 or common.equal(part, ".") or common.equal(part, "..")) return false;
    }
    return true;
}

fn changesLess(_: void, left: Change, right: Change) bool {
    return canonical.utf16LessThan(left.path, right.path);
}
