//! Phrase conditions, secret-safe marker reports, and linked references.
const std = @import("std");
const canonical = @import("../canonical.zig");
const detail = @import("check_detail.zig");
const link_text = @import("check_links.zig");
const matching = @import("check_matching.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Check = detail.Check;
const Pattern = matching.Pattern;
const Error = matching.Error;
const Names = std.StringArrayHashMapUnmanaged(void);

pub fn includes(arena: Allocator, input: []const u8, groups: []const []const Pattern) Error!Check {
    const source = try matching.Source.init(arena, input);
    var output: Writer.Allocating = .init(arena);
    defer output.deinit();
    for (groups) |group| {
        for (group) |pattern| {
            if (try hasMatch(arena, source, pattern, .whole)) break;
        } else {
            output.writer.writeAll(if (output.written().len == 0) "missing: " else ", ") catch return error.OutOfMemory;
            for (group, 0..) |part, index| {
                if (index != 0) output.writer.writeAll(" | ") catch return error.OutOfMemory;
                switch (part) {
                    .literal => |literal| try quote(arena, &output.writer, literal),
                    .matcher => |matcher| output.writer.writeAll(matcher.display) catch return error.OutOfMemory,
                }
            }
        }
    }
    return finish(arena, "includes", "all present", &output);
}

pub fn excludes(arena: Allocator, input: []const u8, forbidden: []const Pattern, id: []const u8) Error!Check {
    const source = try matching.Source.init(arena, input);
    var found: Names = .empty;
    defer found.deinit(arena);
    for (forbidden) |pattern| {
        var search = try matching.Search.init(arena, source, pattern, .whole);
        while (try search.next(arena)) |hit| try found.put(arena, hit.whole.view(source.bytes), {});
    }
    var output: Writer.Allocating = .init(arena);
    defer output.deinit();
    for (found.keys()) |word| {
        output.writer.writeAll(if (output.written().len == 0) "found: " else ", ") catch return error.OutOfMemory;
        try quote(arena, &output.writer, word);
        if (output.written().len > detail.max_detail * 4) break;
    }
    return finish(arena, id, "none found", &output);
}

pub fn opener(arena: Allocator, input: []const u8, phrases: []const []const u8) Error!Check {
    const source = try matching.Source.init(arena, input);
    var output: Writer.Allocating = .init(arena);
    defer output.deinit();
    for (phrases) |phrase| {
        var search = try matching.Search.init(arena, source, .{ .literal = phrase }, .start);
        const hit = try search.next(arena) orelse continue;
        output.writer.writeAll("opens with ") catch return error.OutOfMemory;
        try quote(arena, &output.writer, hit.whole.view(source.bytes));
        break;
    }
    return finish(arena, "opener", "no listed opener", &output);
}

pub const Emission = struct { sink: []const u8, text: []const u8 };

pub fn leakage(arena: Allocator, emissions: []const Emission, markers: []const Pattern) Error!Check {
    var findings: Names = .empty;
    defer findings.deinit(arena);
    for (emissions) |emission| {
        var scratch: std.heap.ArenaAllocator = .init(arena);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const source = try matching.Source.init(temporary, emission.text);
        for (markers, 1..) |marker, index| {
            if (!try hasMatch(temporary, source, marker, .substring)) continue;
            const description = try std.fmt.allocPrint(arena, "{s}: marker {d}", .{ emission.sink, index });
            const slot = try findings.getOrPut(arena, description);
            if (slot.found_existing) arena.free(description);
        }
    }
    var output: Writer.Allocating = .init(arena);
    defer output.deinit();
    for (findings.keys()) |finding| {
        output.writer.writeAll(if (output.written().len == 0) "leaked: " else ", ") catch return error.OutOfMemory;
        output.writer.writeAll(finding) catch return error.OutOfMemory;
        if (output.written().len > detail.max_detail * 4) break;
    }
    return finish(arena, "leakage", "no markers found", &output);
}

pub const Reference = struct { pattern: matching.Matcher, url: []const u8 };

pub fn linkedReferences(arena: Allocator, normalizer: link_text.UrlNormalizer, input: []const u8, references: []const Reference) Error!Check {
    const prose = try link_text.project(arena, input, .prose);
    defer arena.free(prose);
    var goals = try link_text.NormalizedLinks.init(arena, normalizer, input);
    defer goals.deinit(arena);
    var unlinked: Names = .empty;
    defer unlinked.deinit(arena);
    for (references) |reference| {
        var start: usize = 0;
        while (try matching.find(reference.pattern, arena, prose, start)) |match| {
            start = matching.advance(prose, match.whole);
            const captured = (match.capture orelse match.whole).view(prose);
            const wanted = try substitution(arena, reference.url, captured);
            defer arena.free(wanted);
            if (try goals.coversAny(arena, normalizer, &.{wanted})) continue;
            if (std.mem.find(u8, wanted, "/issues/")) |index| {
                const pull = try std.mem.concat(arena, u8, &.{ wanted[0..index], "/pull/", wanted[index + "/issues/".len ..] });
                defer arena.free(pull);
                if (try goals.coversAny(arena, normalizer, &.{pull})) continue;
            }
            try unlinked.put(arena, match.whole.view(prose), {});
        }
    }
    var output: Writer.Allocating = .init(arena);
    defer output.deinit();
    for (unlinked.keys()) |name| {
        output.writer.writeAll(if (output.written().len == 0) "unlinked: " else ", ") catch return error.OutOfMemory;
        output.writer.writeAll(name) catch return error.OutOfMemory;
        if (output.written().len > detail.max_detail * 4) break;
    }
    return finish(arena, "linked-references", "all linked", &output);
}

fn substitution(arena: Allocator, template: []const u8, capture: []const u8) Allocator.Error![]u8 {
    var writer: Writer.Allocating = .init(arena);
    defer writer.deinit();
    var start: usize = 0;
    while (std.mem.findPos(u8, template, start, "$1")) |at| {
        writer.writer.writeAll(template[start..at]) catch return error.OutOfMemory;
        // A string replacement expands ECMAScript's match and context tokens.
        var segment: usize = 0;
        while (std.mem.findScalarPos(u8, capture, segment, '$')) |dollar| {
            if (dollar + 1 == capture.len) break;
            const replacement = switch (capture[dollar + 1]) {
                '$' => "$",
                '&' => "$1",
                '`' => template[0..at],
                '\'' => template[at + 2 ..],
                else => capture[dollar .. dollar + 1],
            };
            writer.writer.writeAll(capture[segment..dollar]) catch return error.OutOfMemory;
            writer.writer.writeAll(replacement) catch return error.OutOfMemory;
            segment = dollar + (if (std.mem.findScalar(u8, "$&`'", capture[dollar + 1]) != null) @as(usize, 2) else 1);
        }
        writer.writer.writeAll(capture[segment..]) catch return error.OutOfMemory;
        start = at + 2;
    }
    writer.writer.writeAll(template[start..]) catch return error.OutOfMemory;
    return writer.toOwnedSlice();
}

fn quote(allocator: Allocator, writer: *Writer, value: []const u8) Error!void {
    canonical.writeWith(allocator, writer, .{ .string = value }, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidText,
    };
}

fn hasMatch(arena: Allocator, source: matching.Source, pattern: Pattern, mode: matching.Mode) Error!bool {
    var search = try matching.Search.init(arena, source, pattern, mode);
    return try search.next(arena) != null;
}

fn finish(arena: Allocator, id: []const u8, pass: []const u8, output: *Writer.Allocating) Error!Check {
    if (output.written().len == 0) return .{ .id = id, .pass = true, .detail = pass };
    return .{ .id = id, .pass = false, .detail = try detail.clipped(arena, try output.toOwnedSlice()) };
}
