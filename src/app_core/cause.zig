//! Canonical intent identity and provenance receipt wire fields.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");

const Text = []const u8;
pub const query = "ref/cause";

pub const PlanRef = union(enum) {
    plan: struct { page: Text, block_id: Text, rev: Text },
    origin: enum { direct, system },

    pub fn jsonStringify(plan: PlanRef, stream: anytype) !void {
        switch (plan) {
            .plan => |value| try stream.write(.{ .page = value.page, .blockId = value.block_id, .rev = value.rev }),
            .origin => |origin| try stream.write(.{ .origin = origin }),
        }
    }
};

pub const Receipt = struct {
    output_ref: Text,
    run_id: Text,
    node_id: Text,
    attempt: u64,
    journal_seq: u64,
    plan_ref: PlanRef,
    prompt_hash: [64]u8,

    pub fn jsonStringify(receipt: Receipt, stream: anytype) !void {
        try stream.write(.{
            .outputRef = receipt.output_ref,
            .runId = receipt.run_id,
            .nodeId = receipt.node_id,
            .attempt = receipt.attempt,
            .journalSeq = receipt.journal_seq,
            .planRef = receipt.plan_ref,
            .promptHash = &receipt.prompt_hash,
        });
    }
};

pub fn promptHash(
    allocator: std.mem.Allocator,
    digest: crypto.Digest,
    operation: Text,
    payload: std.json.Value,
) (canonical.CanonicalError || crypto.DigestError)![32]u8 {
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(allocator);
    try object.put(allocator, "operation", .{ .string = operation });
    try object.put(allocator, "payload", payload);
    const material = try canonical.serialize(allocator, .{ .object = object });
    defer allocator.free(material);
    return digest.hash(material);
}
