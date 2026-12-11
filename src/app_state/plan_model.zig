//! Stable command, event and projection fields for the app plan tree.
const std = @import("std");
const codec = @import("codec.zig");

pub const Status = enum { pending, in_progress, blocked_on_will, done, failed };
pub const Milestone = enum { M0, M1, M2, M3 };
pub const Assumption = struct { text: []const u8, verified: bool };

pub const Node = struct {
    id: []const u8,
    parent: ?[]const u8,
    title: []const u8,
    milestone: Milestone,
    status: Status,
    sources: []const []const u8,
    assumptions: []const Assumption,
    dodFast: []const u8,
    artifactIds: []const []const u8,
    order: u64,
};

pub const NodeView = struct {
    id: []const u8,
    title: []const u8,
    parent: ?[]const u8,
    children: []const []const u8,
    milestone: Milestone,
    status: Status,
    sources: []const []const u8,
    assumptions: []const Assumption,
    dodCommands: struct { fast: []const u8 },
    artifactIds: []const []const u8,
};

pub const Command = union(enum) {
    UpsertPlanNode: struct {
        id: []const u8,
        parent: ?[]const u8,
        title: []const u8,
        milestone: Milestone,
        sources: []const []const u8,
        assumptions: []const []const u8,
        dodFast: []const u8,
        order: u64,
        expectedRevision: ?i64,
    },
    MovePlanNode: struct {
        id: []const u8,
        newParent: ?[]const u8,
        order: u64,
        expectedRevision: ?i64,
    },
    ToggleAssumption: struct { nodeId: []const u8, index: i64, expectedRevision: ?i64 },
    SetNodeStatus: struct { nodeId: []const u8, status: Status, expectedRevision: ?i64 },
    AttachArtifact: struct { nodeId: []const u8, artifactId: []const u8, expectedRevision: ?i64 },

    pub fn decode(allocator: std.mem.Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Command) {
        return codec.parse(Command, allocator, input, limits);
    }
    pub fn jsonStringify(command: Command, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        return codec.writeTagged(command, stream);
    }
};

pub const Event = union(enum) {
    PlanNodeCreated: struct {
        id: []const u8,
        parent: ?[]const u8,
        title: []const u8,
        milestone: Milestone,
        sources: []const []const u8,
        assumptions: []const []const u8,
        dodFast: []const u8,
        order: u64,
    },
    PlanNodeUpdated: struct {
        id: []const u8,
        title: []const u8,
        milestone: Milestone,
        sources: []const []const u8,
        assumptions: []const []const u8,
        dodFast: []const u8,
    },
    PlanNodeMoved: struct { id: []const u8, parent: ?[]const u8, order: u64 },
    AssumptionToggled: struct { id: []const u8, index: i64 },
    NodeStatusSet: struct { id: []const u8, status: Status },
    ArtifactAttached: struct { id: []const u8, artifactId: []const u8 },

    pub fn decode(allocator: std.mem.Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Event) {
        return codec.parse(Event, allocator, input, limits);
    }
    pub fn jsonStringify(event: Event, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        return codec.writeTagged(event, stream);
    }
};

pub const Refusal = enum { revision_mismatch, parent_mismatch, parent_missing, node_missing, cycle, unrooted, assumption_missing };
pub const Decision = union(enum) {
    Accepted: ?Event,
    Refused: Refusal,

    pub fn jsonStringify(decision: Decision, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (decision) {
            .Accepted => |event| {
                if (event) |payload| return stream.write(.{ ._tag = "Accepted", .events = &.{payload} });
                try stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{}) });
            },
            .Refused => |reason| try stream.write(.{ ._tag = "Refused", .reason = reason }),
        }
    }
};
