//! Read-only npm train qualification and consumer tag decisions.
const std = @import("std");
const common = @import("common.zig");
const semver = @import("version.zig");
const dates = @import("../maintainer_site/dates.zig");
const calendar = @import("../triggers/calendar.zig");
const Error = common.ReleaseError;
const Allocator = std.mem.Allocator;
const Text = []const u8;
const max_packages = 512;
const max_gates = 512;

pub const Integrity = struct {
    bytes: [64]u8,

    pub fn hash(contents: []const u8) Integrity {
        var result: Integrity = undefined;
        std.crypto.hash.sha2.Sha512.hash(contents, &result.bytes, .{});
        return result;
    }

    pub fn parse(raw: Text) error{InvalidReleaseManifest}!Integrity {
        if (raw.len != 95 or !std.mem.startsWith(u8, raw, "sha512-")) return error.InvalidReleaseManifest;
        var result: Integrity = undefined;
        std.base64.standard.Decoder.decode(&result.bytes, raw[7..]) catch return error.InvalidReleaseManifest;
        if (!common.equal(raw, &result.text())) return error.InvalidReleaseManifest;
        return result;
    }

    pub fn text(integrity: Integrity) [95]u8 {
        var result: [95]u8 = undefined;
        result[0..7].* = "sha512-".*;
        _ = std.base64.standard.Encoder.encode(result[7..], &integrity.bytes);
        return result;
    }

    pub fn same(left: Integrity, right: Integrity) bool {
        return std.mem.eql(u8, &left.bytes, &right.bytes);
    }

    pub fn jsonStringify(integrity: Integrity, out: *std.json.Stringify) std.Io.Writer.Error!void {
        try out.write(&integrity.text());
    }
};

pub const Package = struct { name: Text, version: Text, filename: Text, integrity: Integrity };
pub const Source = struct { sha: Text, tag: ?Text, dirty: bool };
pub const Toolchain = struct { node: Text, lockfileSha256: Text };

pub const Maintainer = struct { launchUtc: Text, targetReleaseUtc: Text, availableUtc: ?Text = null, launchVersion: Text };
pub const Stage = enum { launch, M };
pub const Manifest = struct {
    schemaVersion: u32 = 1,
    source: Source,
    toolchain: Toolchain,
    packages: []const Package,
    releaseStage: ?Stage = null,
    maintainerRelease: ?Maintainer = null,

    /// Preserve the packer's field order for the candidate's pinned SRI.
    pub fn jsonStringify(manifest: Manifest, out: *std.json.Stringify) std.Io.Writer.Error!void {
        try out.beginObject();
        inline for (.{ "schemaVersion", "source", "toolchain", "packages" }) |field| {
            try out.objectField(field);
            try out.write(@field(manifest, field));
        }
        if (manifest.releaseStage) |stage| {
            try out.objectField("releaseStage");
            try out.write(stage);
        }
        if (manifest.maintainerRelease) |release| {
            try out.objectField("maintainerRelease");
            try out.write(release);
        }
        try out.endObject();
    }

    pub fn integrity(manifest: Manifest, allocator: Allocator) Allocator.Error!Integrity {
        const bytes = try std.json.Stringify.valueAlloc(allocator, manifest, .{});
        defer allocator.free(bytes);
        return Integrity.hash(bytes);
    }
};

pub const GateException = struct { name: Text, command: Text, reason: Text };
pub const GateEvidence = struct { ran: []const Text, exceptions: []const GateException = &.{} };
pub const Smoke = struct { schema_version: u32 = 1, status: enum { passed, failed }, candidate: Integrity, node: Text };

/// Readers must describe one immutable archive and return the digest of actual
/// regular tarball bytes. Names and rosters borrow the call or its allocator.
pub const Archive = struct {
    context: ?*anyopaque,
    roster: *const fn (?*anyopaque, Allocator, std.Io) Error![]const Package,
    names: *const fn (?*anyopaque, Allocator, std.Io) Error![]const Text,
    integrity: *const fn (?*anyopaque, std.Io, Text) Error!?Integrity,
};

pub const Tag = enum { latest, next };
pub const Registry = struct {
    context: ?*anyopaque,
    /// Null means a verified absence. An inaccessible registry is an error.
    read_version: *const fn (?*anyopaque, std.Io, Text, Text) Error!?Integrity,
    read_name: *const fn (?*anyopaque, Allocator, std.Io, Text) Error!?Text,
    read_tag: *const fn (?*anyopaque, Allocator, std.Io, Text, Tag) Error!?Text,
};

pub const Input = struct {
    source_sha: Text,
    release_tag: Text,
    smoke: Smoke,
    gates: GateEvidence,
    expected_gates: GateEvidence,
    node_runtime: Text = "v26.4.0",
    allow_new_names: []const Text = &.{},
};

pub const Preflight = struct {
    allocator: Allocator,
    candidate: Integrity,
    pending: []const usize,

    pub fn deinit(plan: *Preflight) void {
        plan.allocator.free(plan.pending);
        plan.* = undefined;
    }
};

/// Qualify the entire roster before exposing the set of still-absent versions.
/// The returned indices are meaningful only for this exact candidate digest.
pub fn preflight(allocator: Allocator, io: std.Io, manifest: Manifest, archive: Archive, registry: Registry, input: Input) Error!Preflight {
    try io.checkCancel();
    if (manifest.releaseStage == .M or manifest.maintainerRelease != null) {
        if (manifest.releaseStage != .M) return error.InvalidMaintainerRelease;
        _ = try maintainerPlan(allocator, manifest);
        return error.MaintainerPublicationDisabled;
    }
    if (!common.revision(input.source_sha) or !common.equal(input.source_sha, manifest.source.sha)) return error.SourceChanged;
    if (manifest.source.dirty) return error.DirtySource;
    const tag = manifest.source.tag orelse return error.SourceChanged;
    if (!common.equal(tag, input.release_tag) or !std.mem.startsWith(u8, tag, "v")) return error.SourceChanged;
    _ = semver.Version.parse(tag[1..]) catch return error.InvalidReleaseManifest;
    try validateManifest(manifest, tag[1..]);
    const candidate = try manifest.integrity(allocator);
    if (input.smoke.schema_version != 1 or input.smoke.status != .passed or !candidate.same(input.smoke.candidate) or
        !common.equal(input.smoke.node, input.node_runtime)) return error.SmokeEvidenceMismatch;
    try matchGates(input.expected_gates, input.gates);
    for (input.allow_new_names) |name| {
        if (!validName(name) or packageIndex(manifest.packages, name) == null) return error.NewNameRefused;
    }
    if (input.allow_new_names.len > max_packages) return error.NewNameRefused;

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temp = scratch.allocator();
    try verifyArchive(temp, io, manifest.packages, archive);
    var pending: std.ArrayList(usize) = .empty;
    errdefer pending.deinit(allocator);
    var existing: std.StringHashMapUnmanaged(void) = .empty;
    for (manifest.packages, 0..) |package, index| {
        try io.checkCancel();
        if (try registry.read_version(registry.context, io, package.name, package.version)) |known| {
            if (!package.integrity.same(known)) return error.RegistryIntegrityMismatch;
            if (scope(package.name)) |name| try existing.put(temp, name, {});
        } else try pending.append(allocator, index);
    }
    var fresh: std.ArrayList(usize) = .empty;
    for (pending.items) |index| {
        const package = manifest.packages[index];
        if (try registry.read_name(registry.context, temp, io, package.name)) |known| {
            if (!common.equal(known, package.name)) return error.RegistryUnavailable;
            if (scope(package.name)) |name| try existing.put(temp, name, {});
        } else try fresh.append(temp, index);
    }
    for (fresh.items) |index| {
        const name = manifest.packages[index].name;
        if (contains(input.allow_new_names, name)) continue;
        const name_scope = scope(name) orelse return error.NewNameRefused;
        if (!existing.contains(name_scope)) return error.NewNameRefused;
    }
    return .{ .allocator = allocator, .candidate = candidate, .pending = try pending.toOwnedSlice(allocator) };
}

pub const TagDecision = struct { package: usize, tag: Tag, disposition: enum { eligible, keep_newer } };
pub const Promotions = struct {
    allocator: Allocator,
    candidate: Integrity,
    decisions: []const TagDecision,

    pub fn deinit(plan: *Promotions) void {
        plan.allocator.free(plan.decisions);
        plan.* = undefined;
    }
};

/// Recheck the live observations before deriving the prospective tag order.
/// Every version must be visible with the expected bytes, and the CLI goes last.
pub fn planPromotions(allocator: Allocator, io: std.Io, manifest: Manifest, archive: Archive, registry: Registry, input: Input) Error!Promotions {
    var checked = try preflight(allocator, io, manifest, archive, registry, input);
    defer checked.deinit();
    if (checked.pending.len != 0) return error.ReleaseVersionsPending;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var decisions: std.ArrayList(TagDecision) = .empty;
    errdefer decisions.deinit(allocator);
    for ([_]bool{ false, true }) |cli| {
        for (manifest.packages, 0..) |package, index| {
            if (common.equal(package.name, "smthrs") != cli) continue;
            const version = semver.Version.parse(package.version) catch return error.InvalidReleaseManifest;
            for (consumerTags(package.name, version)) |tag| {
                try io.checkCancel();
                const current = try registry.read_tag(registry.context, scratch.allocator(), io, package.name, tag);
                const observed = if (current) |text| semver.Version.parseRegistry(text) catch return error.RegistryUnavailable else null;
                try decisions.append(allocator, .{
                    .package = index,
                    .tag = tag,
                    .disposition = if (observed != null and observed.?.order(version) == .gt) .keep_newer else .eligible,
                });
            }
        }
    }
    return .{ .allocator = allocator, .candidate = checked.candidate, .decisions = try decisions.toOwnedSlice(allocator) };
}

pub fn consumerTags(name: Text, version: semver.Version) []const Tag {
    if (version.prerelease == null) return &.{.latest};
    if (common.equal(name, "smithers-ci")) return &.{ .next, .latest };
    return &.{.next};
}

fn validateManifest(manifest: Manifest, version: Text) Error!void {
    if (manifest.schemaVersion != 1 or manifest.packages.len == 0 or manifest.packages.len > max_packages or
        !common.text(manifest.toolchain.node, 64) or manifest.toolchain.lockfileSha256.len != 64 or
        !common.lowerHex(manifest.toolchain.lockfileSha256)) return error.InvalidReleaseManifest;
    for (manifest.packages, 0..) |entry, index| {
        if (!validName(entry.name) or !filename(entry.filename) or !common.equal(entry.version, version)) return error.InvalidReleaseManifest;
        for (manifest.packages[0..index]) |prior| {
            if (common.equal(entry.name, prior.name) or common.equal(entry.filename, prior.filename)) return error.InvalidReleaseManifest;
        }
    }
}

fn verifyArchive(allocator: Allocator, io: std.Io, packages: []const Package, archive: Archive) Error!void {
    const roster = try archive.roster(archive.context, allocator, io);
    if (roster.len != packages.len) return error.RosterMismatch;
    for (packages, roster) |entry, legacy| {
        if (!common.equal(entry.name, legacy.name) or !common.equal(entry.version, legacy.version) or
            !common.equal(entry.filename, legacy.filename) or !entry.integrity.same(legacy.integrity)) return error.RosterMismatch;
        const observed = (try archive.integrity(archive.context, io, entry.filename)) orelse return error.LocalIntegrityMismatch;
        if (!entry.integrity.same(observed)) return error.LocalIntegrityMismatch;
    }
    const files = try archive.names(archive.context, allocator, io);
    if (files.len > max_packages * 4) return error.RosterMismatch;
    var matched: std.StaticBitSet(max_packages) = .empty;
    for (files) |file| {
        if (!std.mem.endsWith(u8, file, ".tgz")) continue;
        for (packages, 0..) |entry, index| {
            if (!common.equal(file, entry.filename)) continue;
            if (matched.isSet(index)) return error.RosterMismatch;
            matched.set(index);
            break;
        } else return error.RosterMismatch;
    }
    if (matched.count() != packages.len) return error.RosterMismatch;
}

pub fn matchGates(expected: GateEvidence, observed: GateEvidence) Error!void {
    if (expected.ran.len == 0 or expected.ran.len > max_gates or expected.exceptions.len > max_gates or
        observed.ran.len != expected.ran.len or observed.exceptions.len != expected.exceptions.len) return error.GateEvidenceMismatch;
    for (expected.ran, observed.ran, 0..) |name, recorded, index| {
        if (!common.text(name, 256) or !common.equal(name, recorded) or contains(expected.ran[0..index], name)) return error.GateEvidenceMismatch;
    }
    for (expected.exceptions, observed.exceptions, 0..) |exception, recorded, index| {
        if (!common.text(exception.name, 256) or !common.text(exception.command, 4096) or !common.text(exception.reason, 4096) or
            contains(expected.ran, exception.name) or !common.equal(exception.name, recorded.name) or
            !common.equal(exception.command, recorded.command) or !common.equal(exception.reason, recorded.reason)) return error.GateEvidenceMismatch;
        for (expected.exceptions[0..index]) |prior| if (common.equal(prior.name, exception.name)) return error.GateEvidenceMismatch;
    }
}

pub const MaintainerPlan = struct {
    launch_utc: i64,
    target_utc: i64,
    available_utc: ?i64,
    state: enum { blocked } = .blocked,

    pub const required_checks = [_]Text{ "C-MNT-01", "C-MNT-02", "C-MNT-03", "C-MNT-04", "C-MNT-05", "C-MNT-06", "C-REL-03", "C-SEC-02", "C-SEC-03", "C-COL-04", "C-MCH-06" };
};

pub fn maintainerPlan(allocator: Allocator, manifest: Manifest) Error!MaintainerPlan {
    const release = manifest.maintainerRelease orelse return error.InvalidMaintainerRelease;
    const tag = manifest.source.tag orelse return error.InvalidMaintainerRelease;
    if (!std.mem.startsWith(u8, tag, "v")) return error.InvalidMaintainerRelease;
    _ = semver.Version.parse(tag[1..]) catch return error.InvalidMaintainerRelease;
    _ = semver.Version.parse(release.launchVersion) catch return error.InvalidMaintainerRelease;
    if (common.equal(release.launchVersion, tag[1..])) return error.InvalidMaintainerRelease;
    const launch = try exactUtc(allocator, release.launchUtc);
    const target = try exactUtc(allocator, release.targetReleaseUtc);
    if (target != launch + 7 * dates.day_ms) return error.InvalidMaintainerRelease;
    const available = if (release.availableUtc) |stamp| try exactUtc(allocator, stamp) else null;
    if (available) |stamp| if (stamp < target or stamp >= target + dates.day_ms) return error.InvalidMaintainerRelease;
    return .{ .launch_utc = launch, .target_utc = target, .available_utc = available };
}

fn exactUtc(allocator: Allocator, value: Text) Error!i64 {
    if (value.len != 24 or !std.mem.endsWith(u8, value, ".000Z")) return error.InvalidMaintainerRelease;
    const stamp = dates.Clock.utc.parsed(value) orelse return error.InvalidMaintainerRelease;
    const exact = calendar.iso(allocator, stamp) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidMaintainerRelease,
    };
    defer allocator.free(exact);
    if (!common.equal(exact, value)) return error.InvalidMaintainerRelease;
    return stamp;
}

fn scope(name: Text) ?Text {
    if (name.len == 0 or name[0] != '@') return null;
    const slash = std.mem.findScalar(u8, name, '/') orelse return null;
    return name[0..slash];
}

fn filename(name: Text) bool {
    if (name.len <= 4 or name.len > 255 or !std.mem.endsWith(u8, name, ".tgz") or name[0] == '-') return false;
    for (name) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '_', '-', '~' => {},
        else => return false,
    };
    return true;
}

fn validName(name: Text) bool {
    if (name.len == 0 or name.len > 214) return false;
    if (scope(name)) |scoped| return namePart(scoped[1..]) and namePart(name[scoped.len + 1 ..]);
    return namePart(name);
}

fn namePart(part: Text) bool {
    if (part.len == 0 or !(std.ascii.isLower(part[0]) or std.ascii.isDigit(part[0]))) return false;
    for (part[1..]) |ch| switch (ch) {
        'a'...'z', '0'...'9', '.', '_', '-', '~' => {},
        else => return false,
    };
    return true;
}

fn contains(list: []const Text, name: Text) bool {
    for (list) |item| if (common.equal(item, name)) return true;
    return false;
}

fn packageIndex(list: []const Package, name: Text) ?usize {
    for (list, 0..) |package, index| if (common.equal(package.name, name)) return index;
    return null;
}
