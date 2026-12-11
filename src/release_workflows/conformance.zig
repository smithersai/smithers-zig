//! Synthetic read-only release workflow conformance.
const std = @import("std");
const common = @import("common.zig");
const versions = @import("version.zig");
const publication = @import("publication.zig");
const repository = @import("repository.zig");
const rollout = @import("rollout.zig");
const maintenance = @import("maintenance.zig");
const Allocator = std.mem.Allocator;
const Text = []const u8;
const Error = common.ReleaseError;

const commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const base = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const other = "cccccccccccccccccccccccccccccccccccccccc";
const lockfile = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const release_version = "1.0.0-rc.2";

test "release versions refuse prefixes, metadata and leading zero identifiers" {
    for ([_]Text{ "v1.0.0", "1.0.0+scope", "01.2.3", "1.02.3", "1.2.3-rc.02", "1.0", "1.0.0-", "1.0.0-beta..foo" }) |value| {
        try std.testing.expectError(error.InvalidVersion, versions.Version.parse(value));
    }
    const first = try versions.Version.parse("1.0.0-rc.2");
    const next = try versions.Version.parse("1.0.0-rc.10");
    const stable = try versions.Version.parse("1.0.0");
    try std.testing.expectEqual(std.math.Order.lt, first.order(next));
    try std.testing.expectEqual(std.math.Order.lt, next.order(stable));
    try std.testing.expectEqual(std.math.Order.eq, stable.order(try versions.Version.parseRegistry("1.0.0+npm.1")));
}

const ReleaseFixture = struct {
    packages: [4]publication.Package = .{
        .{ .name = "@smthrs/old", .filename = "old.tgz", .version = release_version, .integrity = undefined },
        .{ .name = "smthrs", .filename = "smthrs.tgz", .version = release_version, .integrity = undefined },
        .{ .name = "@smthrs/new", .filename = "new.tgz", .version = release_version, .integrity = undefined },
        .{ .name = "smithers-ci", .filename = "ci.tgz", .version = release_version, .integrity = undefined },
    },
    ready: std.StaticBitSet(4) = .empty,
    existing: std.StaticBitSet(4) = .empty,
    mismatch: ?usize = null,
    corrupt_file: ?usize = null,
    extra_tarball: bool = false,
    reads: usize = 0,
    name_reads: usize = 0,
    tag_reads: usize = 0,

    fn init() ReleaseFixture {
        var fixture: ReleaseFixture = .{};
        for (&fixture.packages) |*entry| entry.integrity = publication.Integrity.hash(entry.name);
        fixture.ready.set(0);
        fixture.existing.set(1);
        return fixture;
    }

    fn manifest(fixture: *const ReleaseFixture) publication.Manifest {
        return .{ .source = .{ .sha = commit, .tag = "v" ++ release_version, .dirty = false }, .toolchain = .{ .node = "v26.4.0", .lockfileSha256 = lockfile }, .packages = &fixture.packages };
    }

    fn input(fixture: *const ReleaseFixture) !publication.Input {
        const evidence: publication.GateEvidence = .{
            .ran = &.{ "unit", "module inventory" },
            .exceptions = &.{.{ .name = "platform smoke", .command = "platform-only", .reason = "host unavailable" }},
        };
        return .{
            .source_sha = commit,
            .release_tag = "v" ++ release_version,
            .smoke = .{ .status = .passed, .candidate = try fixture.manifest().integrity(std.testing.allocator), .node = "v26.4.0" },
            .gates = evidence,
            .expected_gates = evidence,
        };
    }

    fn archive(fixture: *ReleaseFixture) publication.Archive {
        return .{ .context = fixture, .roster = roster, .names = names, .integrity = tarball };
    }

    fn registry(fixture: *ReleaseFixture) publication.Registry {
        return .{ .context = fixture, .read_version = readVersion, .read_name = readName, .read_tag = readTag };
    }

    fn roster(ctx: ?*anyopaque, _: Allocator, _: std.Io) Error![]const publication.Package {
        const fixture: *ReleaseFixture = @ptrCast(@alignCast(ctx.?));
        return &fixture.packages;
    }

    fn names(ctx: ?*anyopaque, _: Allocator, _: std.Io) Error![]const Text {
        const fixture: *ReleaseFixture = @ptrCast(@alignCast(ctx.?));
        return if (fixture.extra_tarball)
            &.{ "old.tgz", "smthrs.tgz", "new.tgz", "ci.tgz", "old-copy.tgz" }
        else
            &.{ "new.tgz", "old.tgz", "manifest.json", "smthrs.tgz", "ci.tgz" };
    }

    fn tarball(ctx: ?*anyopaque, _: std.Io, filename: Text) Error!?publication.Integrity {
        const fixture: *ReleaseFixture = @ptrCast(@alignCast(ctx.?));
        for (fixture.packages, 0..) |entry, index| {
            if (!common.equal(entry.filename, filename)) continue;
            if (fixture.corrupt_file == index) return publication.Integrity.hash("changed content");
            return publication.Integrity.hash(entry.name);
        }
        return null;
    }

    fn readVersion(ctx: ?*anyopaque, _: std.Io, name: Text, version: Text) Error!?publication.Integrity {
        const fixture: *ReleaseFixture = @ptrCast(@alignCast(ctx.?));
        fixture.reads += 1;
        if (!common.equal(version, release_version)) return error.RegistryUnavailable;
        for (fixture.packages, 0..) |entry, index| {
            if (!common.equal(entry.name, name)) continue;
            if (fixture.mismatch == index) return publication.Integrity.hash("different registry bytes");
            return if (fixture.ready.isSet(index)) entry.integrity else null;
        }
        return error.RegistryUnavailable;
    }

    fn readName(ctx: ?*anyopaque, _: Allocator, _: std.Io, name: Text) Error!?Text {
        const fixture: *ReleaseFixture = @ptrCast(@alignCast(ctx.?));
        fixture.name_reads += 1;
        for (fixture.packages, 0..) |entry, index| {
            if (!common.equal(entry.name, name)) continue;
            return if (fixture.existing.isSet(index)) entry.name else null;
        }
        return error.RegistryUnavailable;
    }

    fn readTag(ctx: ?*anyopaque, _: Allocator, _: std.Io, name: Text, tag: publication.Tag) Error!?Text {
        const fixture: *ReleaseFixture = @ptrCast(@alignCast(ctx.?));
        fixture.tag_reads += 1;
        return if (common.equal(name, "smithers-ci") and tag == .latest) "1.0.0-rc.10" else null;
    }
};

test "publication preflight verifies whole-train integrity and new naming authority" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture = ReleaseFixture.init();
    const manifest = fixture.manifest();
    var input = try fixture.input();
    try std.testing.expectError(error.NewNameRefused, publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    try std.testing.expectEqual(@as(usize, 3), fixture.name_reads);
    input.allow_new_names = &.{"smithers-ci"};
    var plan = try publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input);
    defer plan.deinit();
    try std.testing.expectEqualSlices(usize, &.{ 1, 2, 3 }, plan.pending);
    try std.testing.expect(plan.candidate.same(input.smoke.candidate));
    fixture.name_reads = 0;
    fixture.mismatch = 3;
    try std.testing.expectError(error.RegistryIntegrityMismatch, publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    try std.testing.expectEqual(@as(usize, 0), fixture.name_reads);
}

test "candidate integrity follows the pinned JSON serialization and canonical SRI" {
    const allocator = std.testing.allocator;
    const fixture = ReleaseFixture.init();
    var manifest = fixture.manifest();
    manifest.packages = manifest.packages[0..1];
    const sri = "sha512-SkqwGlvlnPLlQNysB2TCIcmUxxYh7BsbCkehX7b48yfRxr7pj18eerxQ/DhfYLNCCXr4bYiU+aXHVsfjBclOYQ==";
    const candidate = try manifest.integrity(allocator);
    try std.testing.expectEqualStrings(sri, &candidate.text());
    try std.testing.expect(candidate.same(try publication.Integrity.parse(sri)));
    try std.testing.expectError(error.InvalidReleaseManifest, publication.Integrity.parse("sha512-not-base64"));
}

test "archive, clean source and smoke/gate evidence refuse before a registry read" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture = ReleaseFixture.init();
    const manifest = fixture.manifest();
    var input = try fixture.input();
    input.smoke.candidate = publication.Integrity.hash("stale candidate");
    try std.testing.expectError(error.SmokeEvidenceMismatch, publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    input = try fixture.input();
    input.gates.ran = &.{ "module inventory", "unit" };
    try std.testing.expectError(error.GateEvidenceMismatch, publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    input = try fixture.input();
    fixture.extra_tarball = true;
    try std.testing.expectError(error.RosterMismatch, publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    fixture.extra_tarball = false;
    fixture.corrupt_file = 1;
    try std.testing.expectError(error.LocalIntegrityMismatch, publication.preflight(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    var dirty = manifest;
    dirty.source.dirty = true;
    try std.testing.expectError(error.DirtySource, publication.preflight(allocator, io, dirty, fixture.archive(), fixture.registry(), input));
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
}

test "promotions wait for all verified versions, keep newer tags and place the CLI last" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture = ReleaseFixture.init();
    var input = try fixture.input();
    input.allow_new_names = &.{"smithers-ci"};
    const manifest = fixture.manifest();
    try std.testing.expectError(error.ReleaseVersionsPending, publication.planPromotions(allocator, io, manifest, fixture.archive(), fixture.registry(), input));
    try std.testing.expectEqual(@as(usize, 0), fixture.tag_reads);
    fixture.ready = .full;
    var plan = try publication.planPromotions(allocator, io, manifest, fixture.archive(), fixture.registry(), input);
    defer plan.deinit();
    try std.testing.expectEqualDeep(&[_]publication.TagDecision{
        .{ .package = 0, .tag = .next, .disposition = .eligible },
        .{ .package = 2, .tag = .next, .disposition = .eligible },
        .{ .package = 3, .tag = .next, .disposition = .eligible },
        .{ .package = 3, .tag = .latest, .disposition = .keep_newer },
        .{ .package = 1, .tag = .next, .disposition = .eligible },
    }, plan.decisions);
}

test "maintainer stage remains blocked even if the observed UTC date is on day seven" {
    const allocator = std.testing.allocator;
    var fixture = ReleaseFixture.init();
    var manifest = fixture.manifest();
    manifest.releaseStage = .M;
    manifest.maintainerRelease = .{
        .launchUtc = "2026-10-25T14:00:00.000Z",
        .targetReleaseUtc = "2026-11-01T14:00:00.000Z",
        .availableUtc = "2026-11-01T15:00:00.000Z",
        .launchVersion = "1.0.0-rc.1",
    };
    const plan = try publication.maintainerPlan(allocator, manifest);
    try std.testing.expectEqual(@as(i64, 604_800_000), plan.target_utc - plan.launch_utc);
    try std.testing.expectEqual(.blocked, plan.state);
    try std.testing.expectError(error.MaintainerPublicationDisabled, publication.preflight(allocator, std.testing.io, manifest, fixture.archive(), fixture.registry(), try fixture.input()));
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    manifest.maintainerRelease.?.launchUtc = "2026-02-30T00:00:00.000Z";
    try std.testing.expectError(error.InvalidMaintainerRelease, publication.maintainerPlan(allocator, manifest));
}

const RepositoryFixture = struct {
    current: repository.Snapshot = .{ .head = commit, .branch = "main", .dirty = false, .current_version = release_version },
    published: ?Text = "1.0.0-rc.1",
    ancestor: bool = true,
    reads: usize = 0,
    diff: repository.Digest = @splat(7),

    fn repositoryReader(fixture: *RepositoryFixture) repository.Repository {
        return .{ .context = fixture, .snapshot = snapshot, .resolve_ref = resolve, .is_ancestor = checkAncestry };
    }

    fn registry(fixture: *RepositoryFixture) repository.RegistryHistory {
        return .{ .context = fixture, .last_published = latest };
    }

    fn changed(fixture: *RepositoryFixture) repository.AffectedSource {
        return .{ .context = fixture, .diff = readDiff };
    }

    fn snapshot(ctx: ?*anyopaque, _: Allocator, _: std.Io) Error!repository.Snapshot {
        const fixture: *RepositoryFixture = @ptrCast(@alignCast(ctx.?));
        return fixture.current;
    }

    fn resolve(_: ?*anyopaque, _: Allocator, _: std.Io, ref: Text) Error!?Text {
        return if (common.equal(ref, "v1.0.0-rc.1") or common.equal(ref, "baseline")) base else null;
    }

    fn checkAncestry(ctx: ?*anyopaque, _: std.Io, _: Text, _: Text) Error!bool {
        const fixture: *RepositoryFixture = @ptrCast(@alignCast(ctx.?));
        return fixture.ancestor;
    }

    fn latest(ctx: ?*anyopaque, _: Allocator, _: std.Io) Error!?Text {
        const fixture: *RepositoryFixture = @ptrCast(@alignCast(ctx.?));
        fixture.reads += 1;
        return fixture.published;
    }

    fn readDiff(ctx: ?*anyopaque, _: std.Io, _: ?Text, _: Text) Error!repository.Digest {
        const fixture: *RepositoryFixture = @ptrCast(@alignCast(ctx.?));
        fixture.reads += 1;
        return fixture.diff;
    }
};

test "release collection anchors to the last published version or an explicit ancestor" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: RepositoryFixture = .{};
    var detected = try repository.collect(allocator, io, fixture.repositoryReader(), fixture.registry(), .{ .version = release_version });
    defer detected.deinit();
    try std.testing.expect(detected.preview);
    try std.testing.expectEqualStrings("v1.0.0-rc.1", detected.from_ref);
    try std.testing.expectEqualStrings(base, detected.from_sha);
    fixture.published = null;
    try std.testing.expectError(error.RegistryUnavailable, repository.collect(allocator, io, fixture.repositoryReader(), fixture.registry(), .{ .version = release_version }));
    var explicit = try repository.collect(allocator, io, fixture.repositoryReader(), fixture.registry(), .{ .version = release_version, .from = "baseline" });
    defer explicit.deinit();
    try std.testing.expectEqualStrings(commit, explicit.source_sha);
    fixture.current.dirty = true;
    try std.testing.expectError(error.DirtySource, repository.collect(allocator, io, fixture.repositoryReader(), fixture.registry(), .{ .version = release_version, .phase = .publish }));
    fixture.ancestor = false;
    try std.testing.expectError(error.ReleaseAnchorNotAncestor, repository.collect(allocator, io, fixture.repositoryReader(), fixture.registry(), .{ .version = release_version, .from = "baseline" }));
}

test "affected landing retains proven regression and binds order-independent changes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const file: repository.Node = .{ .kind = .file, .digest = @splat(8) };
    const other_file: repository.Node = .{ .kind = .symlink, .digest = @splat(9) };
    const section: repository.Change = .{ .path = "src/first.zig", .before = null, .after = file };
    const link: repository.Change = .{ .path = "src/next.zig", .before = file, .after = other_file };
    const hash = try repository.hashChanges(allocator, .standard, &.{ section, link });
    try std.testing.expectEqual(hash, try repository.hashChanges(allocator, .standard, &.{ link, section }));
    var edited = section;
    edited.after.?.executable = true;
    try std.testing.expect(!std.mem.eql(u8, &hash, &(try repository.hashChanges(allocator, .standard, &.{ link, edited }))));
    var fixture: RepositoryFixture = .{ .diff = hash };
    var receipt: repository.AffectedReceipt = .{ .status = .passed, .base = base, .head = commit, .diff = hash, .proven = .{ .targets = 2 } };
    try std.testing.expectEqual(@as(u32, 2), (try repository.checkAffected(io, fixture.changed(), receipt, base, other)).passed.targets);
    fixture.diff = @splat(1);
    try std.testing.expectEqual(.source_changed, (try repository.checkAffected(io, fixture.changed(), receipt, base, other)).incomplete.reason);
    try std.testing.expectEqual(.main_advanced, (try repository.checkAffected(io, fixture.changed(), receipt, other, commit)).incomplete.reason);
    receipt.regressions = true;
    try std.testing.expect((try repository.checkAffected(io, fixture.changed(), receipt, other, commit)) == .refused);
}

test "rollout recovery distinguishes early refusal, baseline recovery and observed rollback" {
    var receipt: rollout.Receipt = .{ .startedAt = "2026-01-01T00:00:00.000Z", .updatedAt = "2026-01-01T00:00:00.000Z", .status = .prepared };
    try std.testing.expect((try rollout.reconcile(receipt)) == .record_refused);
    receipt.status = .publishing;
    try std.testing.expect((try rollout.reconcile(receipt)) == .record_rollback_failed);
    receipt.previous = .{ .version = "1.0.0", .revision = base };
    try std.testing.expectEqualStrings(base, (try rollout.reconcile(receipt)).restore_baseline.revision);
    const policy: rollout.Policy = .{ .checks = &.{ "primary", "ambient" }, .rollback_checks = &.{"primary"} };
    receipt.status = .checking;
    receipt.candidate = .{ .version = "2.0.0", .revision = commit };
    receipt.checks = &.{ .{ .name = "primary", .status = .passed }, .{ .name = "ambient", .status = .failed } };
    try std.testing.expectEqual(rollout.CandidateOutcome.failed, try rollout.assessCandidate(policy, receipt));
    receipt.checks = &.{ .{ .name = "primary", .status = .failed }, .{ .name = "ambient", .status = .passed } };
    try std.testing.expectEqual(rollout.CandidateOutcome.rollback_required, try rollout.assessCandidate(policy, receipt));
    receipt.status = .restoring;
    receipt.baseline = receipt.checks;
    receipt.reverification = receipt.checks;
    receipt.rollback = .succeeded;
    try std.testing.expectEqual(rollout.Status.@"rolled-back", try rollout.assessRestored(policy, receipt));
    receipt.baseline = &.{ .{ .name = "primary", .status = .passed }, .{ .name = "ambient", .status = .passed } };
    try std.testing.expectEqual(rollout.Status.@"rollback-failed", try rollout.assessRestored(policy, receipt));
}

test "rollout recovery reads only the trusted latest receipt" {
    const Fixture = struct {
        receipt: ?rollout.Receipt,

        fn last(ctx: ?*anyopaque, _: std.Io) rollout.Error!?rollout.Receipt {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            return fixture.receipt;
        }
    };
    var fixture: Fixture = .{ .receipt = null };
    const source: rollout.ReceiptSource = .{ .context = &fixture, .last = Fixture.last };
    try std.testing.expect((try rollout.checkRecovery(std.testing.io, source)) == .no_interruption);
    fixture.receipt = .{ .startedAt = "2026-01-01T00:00:00.000Z", .updatedAt = "2026-01-01T00:00:00.000Z", .status = .restoring, .previous = .{ .version = "1.0.0", .revision = base } };
    try std.testing.expectEqualStrings(base, (try rollout.checkRecovery(std.testing.io, source)).restore_baseline.revision);
}

test "worker qualification binds a retained adoption receipt to immutable candidate bytes" {
    const Fixture = struct {
        result: rollout.WorkerQualification,

        fn read(ctx: ?*anyopaque, _: std.Io) rollout.Error!rollout.WorkerQualification {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            return fixture.result;
        }
    };
    const io = std.testing.io;
    const artifact: rollout.WorkerArtifact = .{ .revision = commit, .sha256 = lockfile };
    var fixture: Fixture = .{ .result = .{
        .app = .@"bug-worker",
        .mainRevision = commit,
        .gate = .{ .revision = commit, .status = .passed },
        .artifact = artifact,
        .adoption = .{ .artifact = artifact, .status = .retained, .receipt = "offline adoption fixture" },
    } };
    const source: rollout.WorkerEvidence = .{ .context = &fixture, .qualification = Fixture.read };
    try rollout.qualifyWorker(io, source, .@"bug-worker", artifact);
    fixture.result.adoption.status = .@"replacement-required";
    try std.testing.expectError(error.WorkerQualificationRefused, rollout.qualifyWorker(io, source, .@"bug-worker", artifact));
    fixture.result.adoption.status = .retained;
    fixture.result.adoption.artifact.revision = other;
    try std.testing.expectError(error.WorkerQualificationRefused, rollout.qualifyWorker(io, source, .@"bug-worker", artifact));
}

test "maintenance backup qualification rejects missing files and permissive key modes" {
    const Fixture = struct {
        seen: []const maintenance.Entry,
        mode: u16 = 0o700,

        fn observe(ctx: ?*anyopaque, _: Allocator, _: std.Io) maintenance.Error!maintenance.Observation {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            return .{ .directory_mode = fixture.mode, .manifest_is_file = true, .files = fixture.seen };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const dump: maintenance.Entry = .{ .path = "postgres.dump", .mode = 0o600, .content = .{ .regular = .{ .size = 42, .sha256 = @splat(3) } } };
    const key: maintenance.Entry = .{ .path = "state/config/secrets.json", .mode = 0o600, .content = .{ .regular = .{ .size = 16, .sha256 = @splat(4) } } };
    var fixture: Fixture = .{ .seen = &.{ dump, key } };
    var manifest: maintenance.Backup = .{ .version = "1.0.0", .postgres_major = 18, .schema_version = 2, .quiesce_op = "offline-receipt", .quiesce_time_ms = 0, .summaries = .full, .files = fixture.seen };
    const inventory: maintenance.Inventory = .{ .context = &fixture, .read = Fixture.observe };
    try std.testing.expectEqual(@as(usize, 2), (try maintenance.verifyBackup(allocator, io, manifest, inventory)).entries);
    fixture.seen = &.{dump};
    try std.testing.expectError(error.BackupMismatch, maintenance.verifyBackup(allocator, io, manifest, inventory));
    var unsafe_key = key;
    unsafe_key.mode = 0o644;
    fixture.seen = &.{ dump, unsafe_key };
    manifest.files = fixture.seen;
    try std.testing.expectError(error.BackupMismatch, maintenance.verifyBackup(allocator, io, manifest, inventory));
    var traversal = key;
    traversal.path = "../key";
    manifest.files = &.{ dump, traversal };
    try std.testing.expectError(error.InvalidBackupManifest, maintenance.verifyBackup(allocator, io, manifest, inventory));
}

test "operational comparison binds row counts, omitted columns and link metadata" {
    const table: maintenance.Table = .{ .name = "install_settings", .excluded = &.{"previous_column"}, .count = 14, .sha256 = @splat(1) };
    const entry: maintenance.Entry = .{ .path = "run/fixture", .mode = 0o755, .content = .{ .symlink = "local-state" } };
    const before: maintenance.Snapshot = .{ .at = 10, .tables = &.{table}, .files = &.{entry} };
    var after: maintenance.Snapshot = .{ .at = 20, .tables = before.tables, .files = before.files };
    const compared = try maintenance.compareSnapshots(before, after);
    try std.testing.expectEqual(@as(i64, 20), compared.after_at);
    var altered = entry;
    altered.content.symlink = "changed-state";
    after.files = &.{altered};
    try std.testing.expectError(error.RestoreMismatch, maintenance.compareSnapshots(before, after));
    after.files = before.files;
    var omitted = table;
    omitted.excluded = &.{"a_different_column"};
    after.tables = &.{omitted};
    try std.testing.expectError(error.RestoreMismatch, maintenance.compareSnapshots(before, after));
}
