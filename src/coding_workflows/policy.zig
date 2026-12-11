//! Offline policy actions from `.smithers/flows/coding/workflow.ts` and `vibe-admission.ts`.
const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const verify = @import("verify.zig");
const Allocator = std.mem.Allocator;
const eql = model.eql;

/// The plan already conforms to the schema. This checks cross-record ownership.
pub fn validatePlan(allocator: Allocator, plan: model.Plan) Allocator.Error!?model.CodingError {
    var groups: std.StringHashMapUnmanaged(void) = .empty;
    defer groups.deinit(allocator);
    var native: std.StringHashMapUnmanaged(void) = .empty;
    defer native.deinit(allocator);
    var checks: std.StringHashMapUnmanaged(void) = .empty;
    defer checks.deinit(allocator);
    for (plan.changes) |change| {
        if ((try groups.getOrPut(allocator, change.id)).found_existing) {
            return try .format(allocator, .invalid_plan, "Duplicate Change {s}", .{change.id});
        }
        checks.clearRetainingCapacity();
        for (change.checks) |check| {
            if ((try checks.getOrPut(allocator, check.id)).found_existing) {
                return try .format(allocator, .invalid_plan, "Duplicate check {s} in {s}", .{ check.id, change.id });
            }
        }
        for (change.atoms) |atom| {
            const identity = atom.changeId orelse continue;
            if ((try native.getOrPut(allocator, identity)).found_existing) {
                return try .format(allocator, .invalid_plan, "JJ change {s} has more than one owner", .{identity});
            }
        }
    }
    return null;
}

pub const FastOutcome = union(enum) { accepted: model.ValidatedChange, refused: model.CodingError };

/// These receipts are the values of the upstream check-ID record.
/// Borrowed input survives in the accepted result. Use an arena for refusal messages.
pub fn fastGate(allocator: Allocator, digest: crypto.Digest, change: model.Change, parent: model.Revision, implementation: model.Implementation, receipts: []const model.Receipt) verify.Error!FastOutcome {
    if (implementation.atoms.len == 0 or !eql(implementation.change, change.id) or
        implementation.atoms.len != change.atoms.len or !implementation.atoms[implementation.atoms.len - 1].sameRevision(implementation.head) or
        !implementation.parent.sameRevision(parent))
    {
        return .{ .refused = try .format(allocator, .stale_revision, "Implementation does not match the planned atoms of {s}", .{change.id}) };
    }
    var identities: std.StringHashMapUnmanaged(void) = .empty;
    defer identities.deinit(allocator);
    try identities.put(allocator, parent.changeId, {});
    var previous = parent;
    for (change.atoms, implementation.atoms) |planned, actual| {
        if (actual.parentCommitIds.len != 1 or !eql(actual.parentCommitIds[0], previous.commitId) or
            (try identities.getOrPut(allocator, actual.changeId)).found_existing)
        {
            return .{ .refused = try .format(allocator, .stale_revision, "JJ atoms of {s} do not form the planned linear progression", .{change.id}) };
        }
        previous = actual;
        if (planned.changeId) |identity| {
            if (!eql(identity, actual.changeId)) {
                return .{ .refused = try .format(allocator, .stale_revision, "Implementation replaced the native JJ identity of {s}", .{change.id}) };
            }
        }
    }
    var first_outage: ?model.Receipt = null;
    var first_failure: ?model.Check = null;
    for (change.checks) |check| {
        if (check.tier != .fast) continue;
        const candidate = findLastReceipt(receipts, check.id);
        if (candidate == null or !try verify.receiptMatches(allocator, digest, implementation, check, candidate.?)) {
            return .{ .refused = try .format(allocator, .invalid_receipt, "Fast receipt {s} does not identify the current revision", .{check.id}) };
        }
        const receipt = candidate.?;
        if (first_outage == null and receipt.status != .passed and receipt.fault == .infra) first_outage = receipt;
        if (first_failure == null and check.required and receipt.status != .passed) first_failure = check;
    }
    if (first_outage) |receipt| return .{ .refused = (try receipt.outage(allocator)).? };
    if (first_failure) |check| {
        return .{ .refused = try .format(allocator, .fast_gate, "{s}: {s} did not pass on the current revision", .{ change.id, check.target }) };
    }
    return .{ .accepted = .{ .implementation = implementation, .receipts = receipts } };
}

pub const Assessment = union(enum) { result: model.Result, refused: model.CodingError };

/// Reads every non-delivery receipt and reports validated or changes-requested.
/// Use an arena for synthesized finding messages and the result's finding list.
pub fn assess(allocator: Allocator, digest: crypto.Digest, plan: model.Plan, changes: []const model.ValidatedChange) verify.Error!Assessment {
    if (changes.len != plan.changes.len) return .{ .refused = .{ .code = .invalid_receipt, .message = "The result is missing planned Changes" } };
    var findings = std.ArrayList(model.Finding).empty;
    defer findings.deinit(allocator);
    var identities: std.StringHashMapUnmanaged(void) = .empty;
    defer identities.deinit(allocator);
    try identities.put(allocator, plan.base.changeId, {});
    for (plan.changes, changes, 0..) |group, change, index| {
        const implementation = change.implementation;
        if (!eql(implementation.change, group.id)) {
            return .{ .refused = .{ .code = .invalid_receipt, .message = "The result reordered the mythical progression" } };
        }
        for (implementation.atoms) |atom| {
            if ((try identities.getOrPut(allocator, atom.changeId)).found_existing) {
                return .{ .refused = try .format(allocator, .stale_revision, "Native JJ change {s} has more than one implemented owner", .{atom.changeId}) };
            }
        }
        for (group.checks) |check| {
            if (check.tier == .delivery) continue;
            const candidate = findFirstReceipt(change.receipts, check.id);
            if (candidate == null or !try verify.receiptMatches(allocator, digest, implementation, check, candidate.?)) {
                return .{ .refused = try .format(allocator, .invalid_receipt, "{s}: {s} has no receipt for the implemented revision", .{ group.id, check.id }) };
            }
            const receipt = candidate.?;
            for (receipt.findings) |finding| {
                var owned = false;
                for (plan.changes[0 .. index + 1]) |owner| {
                    if (eql(owner.id, finding.owner)) {
                        owned = true;
                        break;
                    }
                }
                if (!owned or !eql(finding.sourceCommitId, implementation.head.commitId)) {
                    return .{ .refused = try .format(allocator, .invalid_receipt, "{s} supplied a finding with invalid owner or source revision", .{check.id}) };
                }
            }
            if (try receipt.outage(allocator)) |outage| return .{ .refused = outage };
            if (check.required and receipt.status != .passed and receipt.findings.len == 0) {
                try findings.append(allocator, .{
                    .owner = group.id,
                    .sourceCommitId = implementation.head.commitId,
                    .message = try std.fmt.allocPrint(allocator, "{s}: {s}", .{ check.id, @tagName(receipt.status) }),
                });
                continue;
            }
            try findings.appendSlice(allocator, receipt.findings);
        }
    }
    return .{ .result = .{
        .status = if (findings.items.len == 0) .validated else .@"changes-requested",
        .changes = changes,
        .findings = try findings.toOwnedSlice(allocator),
    } };
}

fn findFirstReceipt(receipts: []const model.Receipt, id: []const u8) ?model.Receipt {
    for (receipts) |receipt| if (eql(receipt.checkId, id)) return receipt;
    return null;
}

fn findLastReceipt(receipts: []const model.Receipt, id: []const u8) ?model.Receipt {
    var remaining = receipts;
    while (remaining.len != 0) {
        const receipt = remaining[remaining.len - 1];
        if (eql(receipt.checkId, id)) return receipt;
        remaining = remaining[0 .. remaining.len - 1];
    }
    return null;
}

pub const HeadReader = struct {
    context: ?*anyopaque = null,
    /// Reads the captured head. A conflicted or absent head is null.
    head: *const fn (?*anyopaque, Allocator, std.Io) verify.VerifyEvidence.ReadError!?model.Revision,
};
pub const Fence = union(enum) { validatedHead: model.Revision, refused: model.CodingError };

/// The reader can return a newer operation fence for the same validated code.
pub fn fenceVibeSource(allocator: Allocator, io: std.Io, reader: HeadReader, assessment: model.Result, retained: model.Result) verify.Error!Fence {
    const invalid: Fence = .{ .refused = .{
        .code = .invalid_receipt,
        .message = "Finalization evidence does not pass the current coding policy",
    } };
    if (assessment.status != .validated or assessment.findings.len != 0) return invalid;
    const current_bytes = try verify.canonicalBytes(allocator, assessment);
    defer allocator.free(current_bytes);
    const retained_bytes = try verify.canonicalBytes(allocator, retained);
    defer allocator.free(retained_bytes);
    if (!eql(current_bytes, retained_bytes)) return invalid;
    if (assessment.changes.len == 0) return .{ .refused = .{
        .code = .invalid_receipt,
        .message = "Finalization has no validated native tip",
    } };
    const final = assessment.changes[assessment.changes.len - 1].implementation.head;
    try io.checkCancel();
    const observed = reader.head(reader.context, allocator, io) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |failure| return failure,
        error.InvalidReceipt, error.EvidenceUnavailable => return .{ .refused = .{
            .code = .unavailable,
            .message = "Finalization could not inspect the current native source",
        } },
    };
    if (observed) |head| {
        if (head.valid() and head.sameCode(final)) return .{ .validatedHead = head };
    }
    return .{ .refused = .{
        .code = .stale_revision,
        .message = "Source changed after validation; revalidate before vibing",
    } };
}
