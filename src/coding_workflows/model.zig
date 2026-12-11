//! Durable coding policy schemas from `.smithers/flows/coding/schema.ts`.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const CodingError = struct {
    pub const tag = "coding/Error";
    pub const Code = enum {
        invalid_plan,
        invalid_request,
        fast_gate,
        check_infra,
        check_configuration,
        check_modified_tree,
        stale_revision,
        invalid_receipt,
        unavailable,
        isolation_required,
        execution,
        source_missing,
        source_changed,
        source_refused,
        not_a_todo_run,
        source_unavailable,
        declined,
        stalled,
        evicted,

        pub fn classify(code: Code) enum { user, factory, infra, dependency } {
            return switch (code) {
                .declined, .invalid_request, .source_missing, .source_changed, .source_refused, .not_a_todo_run, .check_configuration, .check_modified_tree => .user,
                .invalid_plan, .fast_gate, .stale_revision, .stalled, .evicted => .factory,
                .invalid_receipt, .check_infra, .execution => .infra,
                .unavailable, .isolation_required, .source_unavailable => .dependency,
            };
        }
    };
    pub const Route = enum { implement, bug, feature, close };

    _tag: enum { @"coding/Error" } = .@"coding/Error",
    code: Code,
    message: []const u8,
    route: ?Route = null,

    pub fn format(allocator: Allocator, code: Code, comptime pattern: []const u8, args: anytype) Allocator.Error!CodingError {
        return .{ .code = code, .message = try std.fmt.allocPrint(allocator, pattern, args) };
    }
};

pub const Revision = struct {
    changeId: []const u8,
    commitId: []const u8,
    treeId: []const u8,
    operationId: []const u8,
    parentCommitIds: []const []const u8,

    pub fn valid(revision: Revision) bool {
        return nonEmpty(revision.changeId) and nonEmpty(revision.commitId) and nonEmpty(revision.treeId) and
            nonEmpty(revision.operationId) and texts(revision.parentCommitIds);
    }

    pub fn sameCode(left: Revision, right: Revision) bool {
        if (!eql(left.changeId, right.changeId) or !eql(left.commitId, right.commitId) or
            !eql(left.treeId, right.treeId) or left.parentCommitIds.len != right.parentCommitIds.len) return false;
        for (left.parentCommitIds, right.parentCommitIds) |a, b| if (!eql(a, b)) return false;
        return true;
    }

    pub fn sameRevision(left: Revision, right: Revision) bool {
        return eql(left.operationId, right.operationId) and left.sameCode(right);
    }
};

pub const StackBase = struct {
    commitId: []const u8,
    ref: []const u8,

    pub fn valid(source: StackBase) bool {
        const prefix = "refs/smithers/workspaces/";
        const separator = "/sources/";
        if (!hex(source.commitId, 40) or !std.mem.startsWith(u8, source.ref, prefix)) return false;
        const tail = source.ref[prefix.len..];
        if (tail.len != 36 + separator.len + 40 or !std.mem.startsWith(u8, tail[36..], separator)) return false;
        for (tail[0..36]) |byte| if (byte != '-' and !isHex(byte)) return false;
        return hex(tail[36 + separator.len ..], 40);
    }
};

pub const Tier = enum { fast, slow, delivery };
pub const Check = struct {
    id: []const u8,
    target: []const u8,
    flow: []const u8,
    flowDigest: []const u8,
    tier: Tier,
    required: bool,

    pub fn valid(check: Check) bool {
        return id(check.id) and nonEmpty(check.target) and nonEmpty(check.flow) and nonEmpty(check.flowDigest);
    }
};

pub const Finding = struct {
    owner: []const u8,
    message: []const u8,
    sourceCommitId: []const u8,
    output: ?[]const u8 = null,

    fn valid(finding: Finding) bool {
        return id(finding.owner) and nonEmpty(finding.message) and nonEmpty(finding.sourceCommitId) and
            (finding.output == null or nonEmpty(finding.output.?));
    }
};

pub const Implementation = struct {
    change: []const u8,
    parent: Revision,
    atoms: []const Revision,
    head: Revision,
    reads: []const []const u8,
    writes: []const []const u8,

    pub fn valid(implementation: Implementation) bool {
        if (!id(implementation.change) or !implementation.parent.valid() or !implementation.head.valid() or
            implementation.atoms.len == 0 or !texts(implementation.reads) or !texts(implementation.writes)) return false;
        for (implementation.atoms) |atom| if (!atom.valid()) return false;
        return true;
    }

    pub fn reviewBase(implementation: Implementation) ?[]const u8 {
        if (!eql(implementation.parent.commitId, implementation.head.commitId)) return implementation.parent.commitId;
        if (implementation.head.parentCommitIds.len == 1) return implementation.head.parentCommitIds[0];
        return null;
    }
};

pub const Receipt = struct {
    checkId: []const u8,
    target: []const u8,
    tier: Tier,
    change: []const u8,
    commitId: []const u8,
    treeId: []const u8,
    inputDigest: []const u8,
    status: enum { passed, failed, superseded },
    fault: ?enum { infra, factory } = null,
    startedAt: ?i64 = null,
    finishedAt: ?i64 = null,
    evidence: []const u8,
    findings: []const Finding,

    pub fn valid(receipt: Receipt) bool {
        if (!id(receipt.checkId) or !nonEmpty(receipt.target) or !id(receipt.change) or !nonEmpty(receipt.commitId) or
            !nonEmpty(receipt.treeId) or !nonEmpty(receipt.inputDigest) or !std.unicode.utf8ValidateSlice(receipt.evidence)) return false;
        const max_safe_int: i64 = (1 << 53) - 1;
        for ([_]?i64{ receipt.startedAt, receipt.finishedAt }) |maybe_time| {
            const time = maybe_time orelse continue;
            if (time < -max_safe_int or time > max_safe_int) return false;
        }
        for (receipt.findings) |finding| if (!finding.valid()) return false;
        return true;
    }

    pub fn outage(receipt: Receipt, allocator: Allocator) Allocator.Error!?CodingError {
        if (receipt.status == .passed or receipt.fault != .infra) return null;
        return try CodingError.format(allocator, .check_infra, "{s}: check infrastructure unavailable", .{receipt.target});
    }
};

pub const AtomicPlan = struct {
    changeId: ?[]const u8,
    message: []const u8,
    intent: []const u8,
    reads: []const []const u8,
    writes: []const []const u8,
};
pub const Change = struct {
    id: []const u8,
    title: []const u8,
    intent: []const u8,
    implementation: []const u8,
    implementationDigest: []const u8,
    atoms: []const AtomicPlan,
    checks: []const Check,
};
pub const Plan = struct {
    prompt: []const u8,
    memoryRevision: []const u8,
    wikiCitations: ?[]const WikiCitation = null,
    memory: ?[]const MemoryRow = null,
    base: Revision,
    observedHead: ?Revision = null,
    changes: []const Change,
};
pub const WikiCitation = struct { slug: []const u8, pageID: []const u8, revision: i64, digest: []const u8 };
pub const MemoryRow = struct { origin: enum { recall }, bank: []const u8, key: []const u8, text: []const u8 };
pub const ValidatedChange = struct { implementation: Implementation, receipts: []const Receipt };
pub const Result = struct {
    status: enum { validated, @"changes-requested" },
    changes: []const ValidatedChange,
    findings: []const Finding,
};

pub fn id(value: []const u8) bool {
    if (value.len == 0 or value.len > 200 or !std.ascii.isAlphanumeric(value[0])) return false;
    for (value[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "._/-", byte) == null) return false;
    }
    return true;
}

pub fn texts(values: []const []const u8) bool {
    for (values) |value| if (!nonEmpty(value)) return false;
    return true;
}

pub fn nonEmpty(value: []const u8) bool {
    return value.len != 0 and std.unicode.utf8ValidateSlice(value);
}

pub fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn isHex(byte: u8) bool {
    return std.ascii.isDigit(byte) or (byte >= 'a' and byte <= 'f');
}

fn hex(value: []const u8, len: usize) bool {
    if (value.len != len) return false;
    for (value) |byte| if (!isHex(byte)) return false;
    return true;
}
