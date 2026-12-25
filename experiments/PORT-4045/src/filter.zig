//! The query both alternative engines answer.
const std = @import("std");
const smithers = @import("smithers");
const protocol = smithers.control.protocol;
const read = smithers.control.read;

pub const Status = protocol.Status;
pub const status_count = @typeInfo(Status).@"enum".field_names.len;

/// The listing's text filters. The native catalog records no parent, lineage
/// or trigger, so a request naming one matches nothing today.
pub const Filter = struct {
    status: ?Status = null,
    flow: ?[]const u8 = null,
    since: ?f64 = null,
    until: ?f64 = null,
    impossible: bool = false,

    pub fn from(listing: protocol.List) Filter {
        const filters = listing.filters;
        return .{
            .status = filters.status,
            .flow = filters.flowId,
            .since = filters.since,
            .until = filters.until,
            .impossible = filters.parentRunId != null or filters.lineageId != null or filters.triggerId != null,
        };
    }
};

pub const Counts = [status_count]u64;

pub const Board = struct {
    runs: u64 = 0,
    unreadable: u64 = 0,
    statuses: Counts = @splat(0),
    flows: []const FlowLine = &.{},
    causes: []const CauseLine = &.{},
    waiting: []const Wait = &.{},

    pub const FlowLine = struct { flowId: []const u8, counts: Counts };
    pub const CauseLine = struct { cause: []const u8, runs: u64, flows: u64, latestRunId: []const u8 };
    pub const Wait = struct { runId: []const u8, flowId: []const u8, createdAt: u64 };

    pub fn write(board: Board, output: *std.Io.Writer) !void {
        var json: std.json.Stringify = .{ .writer = output, .options = .{ .escape_unicode = true } };
        try json.beginObject();
        try json.objectField("runs");
        try json.write(board.runs);
        try json.objectField("unreadable");
        try json.write(board.unreadable);
        try json.objectField("statuses");
        try writeCounts(&json, board.statuses);
        try json.objectField("flows");
        try json.beginArray();
        for (board.flows) |line| {
            try json.beginObject();
            try json.objectField("flowId");
            try json.write(line.flowId);
            try json.objectField("statuses");
            try writeCounts(&json, line.counts);
            try json.endObject();
        }
        try json.endArray();
        try json.objectField("causes");
        try json.write(board.causes);
        try json.objectField("waiting");
        try json.write(board.waiting);
        try json.endObject();
    }

    fn writeCounts(json: *std.json.Stringify, counts: Counts) !void {
        try json.beginObject();
        inline for (@typeInfo(Status).@"enum".field_names, 0..) |name, i| {
            if (counts[i] != 0) {
                try json.objectField(name);
                try json.write(counts[i]);
            }
        }
        try json.endObject();
    }

    pub const top_causes = 20;
    pub const top_waits = 10;

    pub fn causeBefore(_: void, a: CauseLine, b: CauseLine) bool {
        if (a.runs != b.runs) return a.runs > b.runs;
        return std.mem.lessThan(u8, a.cause, b.cause);
    }

    pub fn flowBefore(_: void, a: FlowLine, b: FlowLine) bool {
        return std.mem.lessThan(u8, a.flowId, b.flowId);
    }
};

pub const CatalogError = read.CatalogError;
