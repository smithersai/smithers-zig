//! Report decisions merge conservative mapping evidence from every occurrence.
const std = @import("std");
const model = @import("model.zig");
const Allocator = model.Allocator;
const Error = model.Error;
const Text = []const u8;

pub const Decision = struct {
    construct: Text,
    target: ?Text,
    rule: Text,
    class: model.Class,
    decidedBy: []const u8 = "scanner",
    occurrences: usize,
    reason: ?Text,

    pub fn jsonStringify(row: Decision, stream: anytype) !void {
        try stream.beginObject();
        inline for (.{ "construct", "target", "rule", "class", "decidedBy", "occurrences" }) |field| {
            try stream.objectField(field);
            try stream.write(@field(row, field));
        }
        if (row.reason) |reason| {
            try stream.objectField("reason");
            try stream.write(reason);
        }
        try stream.endObject();
    }
};

const Accumulated = struct {
    first: model.Mapping,
    class: model.Class,
    count: usize = 0,
    reasons: std.StringHashMapUnmanaged(void) = .empty,
};

pub fn merge(arena: Allocator, occurrences: []const model.Occurrence) Error![]const Decision {
    var rows: std.StringHashMapUnmanaged(Accumulated) = .empty;
    for (occurrences) |site| {
        try validate(site);
        const mapping = site.mapping orelse continue;
        const row = try rows.getOrPut(arena, site.construct);
        if (!row.found_existing) {
            row.value_ptr.* = .{ .first = mapping, .class = mapping.class };
        } else {
            const first = row.value_ptr.first;
            if (!model.equal(first.rule, mapping.rule) or !sameTarget(first.target, mapping.target)) {
                return error.UnsupportedProject;
            }
        }
        row.value_ptr.count += 1;
        if (@backingInt(mapping.class) > @backingInt(row.value_ptr.class)) row.value_ptr.class = mapping.class;
        if (mapping.reason) |reason| {
            var segments = std.mem.splitSequence(u8, reason, "; ");
            while (segments.next()) |segment| {
                if (segment.len > 0) try row.value_ptr.reasons.put(arena, segment, {});
            }
        }
    }
    const result = try arena.alloc(Decision, rows.count());
    var it = rows.iterator();
    for (result) |*decision| {
        const row = it.next().?;
        const value = row.value_ptr.*;
        const reasons = try arena.alloc(Text, value.reasons.count());
        var keys = value.reasons.keyIterator();
        for (reasons) |*reason| reason.* = keys.next().?.*;
        std.mem.sort(Text, reasons, {}, model.less);
        decision.* = .{
            .construct = try arena.dupe(u8, row.key_ptr.*),
            .target = try model.copyOpt(arena, value.first.target),
            .rule = try arena.dupe(u8, value.first.rule),
            .class = value.class,
            .occurrences = value.count,
            .reason = if (reasons.len > 0) try std.mem.join(arena, "; ", reasons) else null,
        };
    }
    std.mem.sort(Decision, result, {}, less);
    return result;
}

pub fn validate(site: model.Occurrence) Error!void {
    if (site.line == 0) return error.InvalidLayout;
    try model.validatePath(site.file);
    try model.validateText(site.construct);
    if (site.mapping) |mapping| {
        try model.validateText(mapping.rule);
        if (mapping.target) |target| try model.validateText(target);
        if (mapping.reason) |reason| try model.validateText(reason);
    }
}

pub fn clone(arena: Allocator, value: model.Occurrence) Error!model.Occurrence {
    var site = value;
    site.file = try arena.dupe(u8, value.file);
    site.construct = try arena.dupe(u8, value.construct);
    if (value.mapping) |mapping| {
        site.mapping = .{
            .class = mapping.class,
            .target = try model.copyOpt(arena, mapping.target),
            .rule = try arena.dupe(u8, mapping.rule),
            .reason = try model.copyOpt(arena, mapping.reason),
        };
    }
    return site;
}

fn sameTarget(left: ?Text, right: ?Text) bool {
    if (left) |text| return if (right) |other| model.equal(text, other) else false;
    return right == null;
}

fn less(_: void, left: Decision, right: Decision) bool {
    return model.less({}, left.construct, right.construct);
}
