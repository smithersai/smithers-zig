//! Deterministic feature admission and tape mutation from the pinned fuzz engine.
const std = @import("std");
const runner = @import("case_runner.zig");
const replay = @import("replay.zig");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;
const FuzzError = runner.FuzzError;

pub const FeedbackLimits = struct { max_features: usize = 8192, max_label_bytes: usize = 1024 };
pub const Feedback = struct {
    allocator: Allocator,
    limits: FeedbackLimits,
    hits: std.array_hash_map.Auto(u32, Hit) = .empty,
    scores: std.array_hash_map.String(f64) = .empty,
    sources: std.array_hash_map.String(void) = .empty,

    const Hit = struct { count: usize, source: []const u8 };

    pub fn observe(feedback: *Feedback, label: []const u8) FuzzError!void {
        return feedback.feature("observations", label);
    }

    pub fn feature(feedback: *Feedback, source: []const u8, label: []const u8) FuzzError!void {
        return feedback.add(source, label);
    }

    /// Keeps the maximum per label. As in the pinned helper, positive infinity
    /// is a score like any other, and one NaN voids the label's execution.
    pub fn score(feedback: *Feedback, label: []const u8, value: f64) FuzzError!void {
        try feedback.admitLabel(label);
        if (feedback.scores.getPtr(label)) |previous| {
            if (std.math.isNan(value) or value > previous.*) previous.* = value;
            return;
        }
        if (feedback.scores.count() >= feedback.limits.max_features) return error.Feedback;
        try feedback.scores.put(feedback.allocator, try feedback.allocator.dupe(u8, label), value);
    }

    fn admitLabel(feedback: Feedback, label: []const u8) FuzzError!void {
        if (label.len > feedback.limits.max_label_bytes or !std.unicode.utf8ValidateSlice(label)) return error.Feedback;
    }

    fn add(feedback: *Feedback, source: []const u8, label: []const u8) FuzzError!void {
        try feedback.admitLabel(source);
        try feedback.admitLabel(label);
        if (std.mem.findScalar(u8, source, 0) != null) return error.Feedback;
        const text = try std.fmt.allocPrint(feedback.allocator, "{s}\x00{s}", .{ source, label });
        defer feedback.allocator.free(text);
        const id = tape.hashString(text, 0) catch return error.Feedback;
        if (feedback.hits.getPtr(id)) |hit| {
            hit.count +|= 1;
            hit.source = try feedback.intern(source);
            return;
        }
        if (feedback.hits.count() == feedback.limits.max_features) return error.Feedback;
        try feedback.hits.put(feedback.allocator, id, .{ .count = 1, .source = try feedback.intern(source) });
    }

    fn intern(feedback: *Feedback, source: []const u8) Allocator.Error![]const u8 {
        if (feedback.sources.getKey(source)) |known| return known;
        const owned = try feedback.allocator.dupe(u8, source);
        try feedback.sources.put(feedback.allocator, owned, {});
        return owned;
    }

    pub fn builtin(feedback: *Feedback, input: replay.Case, outcome: runner.Outcome) FuzzError!void {
        var buf: [32]u8 = undefined;
        try feedback.add("structural", std.fmt.bufPrint(&buf, "size:{d}", .{bucket(input.size)}) catch return error.Feedback);
        try feedback.add("structural", std.fmt.bufPrint(&buf, "bias:{d}", .{input.bias}) catch return error.Feedback);
        try feedback.add("structural", if (input.null_prototype) "null-prototype:true" else "null-prototype:false");
        const tape_bucket = bucket(std.math.log2_int_ceil(usize, input.generation.words.len + 1));
        try feedback.add("structural", std.fmt.bufPrint(&buf, "tape:{d}", .{tape_bucket}) catch return error.Feedback);
        try feedback.add("structural", std.fmt.bufPrint(&buf, "schedule:{d}", .{bucket(input.schedule.words.len)}) catch return error.Feedback);
        switch (outcome) {
            .passed, .returned_false => try feedback.add("causes", "exit:Success"),
            .property_error, .died => |name| {
                try feedback.add("causes", "exit:Failure");
                const tag = if (outcome == .died) "Die" else "Fail";
                const label = try std.fmt.allocPrint(feedback.allocator, "{s}:{s}", .{ tag, if (name.len == 0) "Object" else name });
                defer feedback.allocator.free(label);
                try feedback.add("causes", label);
            },
            .deadlock, .limited => {},
        }
    }
};

/// Generator choices and outcome shapes describe the input, not progress
/// through the program, so they never steer the search once another source does.
pub fn isGuiding(source: []const u8) bool {
    return !std.mem.eql(u8, source, "structural") and !std.mem.eql(u8, source, "causes");
}

fn bucket(count: u64) u32 {
    return if (count < 4) @intCast(count) else if (count < 8) 4 else if (count < 16) 5 else if (count < 32) 6 else if (count < 128) 7 else 8;
}

const Pair = struct {
    hits: usize = 1,
    guided: bool,
    owner: ?usize = null,
};

const Champion = struct { score: f64, owner: usize };
const Input = struct { case: replay.Case, length: usize };

/// Own all maps and inputs in a campaign arena and discard the arena once the
/// campaign returns. Transient mutation and observation storage has separate
/// per-execution ownership.
pub const Search = struct {
    allocator: Allocator,
    generator: runner.CaseGenerator,
    limits: FeedbackLimits,
    max_inputs: usize,
    max_words: usize,
    max_corpus_words: usize,
    used_words: usize = 0,
    guided: usize = 0,
    pairs: std.array_hash_map.Auto(u32, Pair) = .empty,
    champions: std.array_hash_map.String(Champion) = .empty,
    /// Distinct features per source, in the order the sources first reported.
    sources: std.array_hash_map.String(usize) = .empty,
    entries: std.ArrayList(Input) = .empty,

    pub fn admit(search: *Search, candidate: replay.Case, feedback: Feedback) FuzzError!bool {
        var interesting = false;
        for (feedback.hits.keys(), feedback.hits.values()) |id, hit| {
            const key = pairId(id, hit.count);
            if (search.pairs.getPtr(key)) |existing| {
                existing.hits +|= 1;
                continue;
            }
            if (search.pairs.count() == search.limits.max_features) return error.Feedback;
            const guided = isGuiding(hit.source);
            try search.pairs.put(search.allocator, key, .{ .guided = guided });
            if (guided) search.guided += 1;
            if (search.sources.getPtr(hit.source)) |count| {
                count.* += 1;
            } else {
                try search.sources.put(search.allocator, try search.allocator.dupe(u8, hit.source), 1);
            }
            interesting = true;
        }
        const index = search.entries.items.len;
        for (feedback.scores.keys(), feedback.scores.values()) |label, score| {
            if (search.champions.getPtr(label)) |existing| {
                if (!(existing.score < score)) continue;
                existing.* = .{ .score = score, .owner = index };
            } else {
                if (!(score > -std.math.inf(f64))) continue;
                if (search.champions.count() == search.limits.max_features) return error.Feedback;
                try search.champions.put(search.allocator, try search.allocator.dupe(u8, label), .{ .score = score, .owner = index });
            }
            interesting = true;
        }
        if (!interesting) return false;
        const length = std.math.add(usize, candidate.generation.words.len, candidate.schedule.words.len) catch return error.Corpus;
        if (index >= search.max_inputs or length > search.max_corpus_words - search.used_words) return error.Corpus;
        var owned = candidate;
        owned.generation.words = try search.allocator.dupe(u32, candidate.generation.words);
        owned.schedule.words = try search.allocator.dupe(u32, candidate.schedule.words);
        try search.entries.append(search.allocator, .{ .case = owned, .length = length });
        search.used_words += length;
        for (feedback.hits.keys(), feedback.hits.values()) |id, hit| {
            const pair = search.pairs.getPtr(pairId(id, hit.count)).?;
            if (pair.owner) |previous| if (search.entries.items[previous].length <= length) continue;
            pair.owner = index;
        }
        return true;
    }

    pub fn proposal(search: *Search, allocator: Allocator, index: u64) FuzzError!replay.Case {
        search.generator.index = index;
        if (search.entries.items.len == 0 or index < 32 or search.generator.rng.below(8) == 0) return search.generator.next();
        const chosen = if (search.generator.rng.below(4) == 0)
            search.pickIndex()
        else
            try search.energeticIndex(allocator);
        return search.mutate(allocator, search.entries.items[chosen].case);
    }

    fn pickIndex(search: *Search) usize {
        return @intCast(search.generator.rng.below(search.entries.items.len));
    }

    fn energeticIndex(search: *Search, allocator: Allocator) FuzzError!usize {
        var energy: std.array_hash_map.Auto(usize, f64) = .empty;
        defer energy.deinit(allocator);
        var total: f64 = 0;
        for (search.champions.values()) |champion| {
            const entry = try energy.getOrPut(allocator, champion.owner);
            if (!entry.found_existing) total += 1;
            entry.value_ptr.* = 1;
        }
        for (search.pairs.values()) |pair| {
            if (search.guided > 0 and !pair.guided) continue;
            const owner = pair.owner orelse continue;
            const rarity = 1.0 / @as(f64, @floatFromInt(pair.hits));
            const entry = try energy.getOrPut(allocator, owner);
            const old = if (entry.found_existing) entry.value_ptr.* else 0;
            entry.value_ptr.* = @max(old, rarity);
            total += entry.value_ptr.* - old;
        }
        var pick = @as(f64, @floatFromInt(search.generator.rng.next())) / 0x100000000 * total;
        var chosen: usize = 0;
        for (energy.keys(), energy.values()) |index, rarity| {
            chosen = index;
            pick -= rarity;
            if (pick < 0) break;
        }
        return chosen;
    }

    fn mutate(search: *Search, allocator: Allocator, parent: replay.Case) FuzzError!replay.Case {
        var candidate = parent;
        var count: usize = 1;
        const rng = &search.generator.rng;
        const maximum = @min(search.max_words, 4096);
        while (count < 8 and rng.below(2) == 0) count += 1;
        for (0..count) |_| {
            const schedule = candidate.schedule.words.len != 0 and rng.below(2) == 0;
            const selected = if (schedule) &candidate.schedule else &candidate.generation;
            var words: std.ArrayList(u32) = .empty;
            try words.appendSlice(allocator, selected.words);
            const pos: usize = @intCast(rng.below(words.items.len + 1));
            const length: usize = @intCast(1 + rng.below(@min(16, words.items.len + 1)));
            const source = search.entries.items[search.pickIndex()].case;
            const prev = if (pos < words.items.len) words.items[pos] else null;
            const other_words = if (schedule) source.schedule.words else source.generation.words;
            const span = @min(length, words.items.len - pos);
            switch (rng.below(if (words.items.len == 0) 1 else 14)) {
                0 => {
                    var generated: [16]u32 = undefined;
                    for (generated[0..length]) |*word| word.* = rng.next();
                    try words.insertSlice(allocator, pos, generated[0..length]);
                },
                1 => try set(&words, allocator, pos, rng.next()),
                2 => {
                    const boundaries = [_]u32{ 0, 1, 0x7fffffff, 0x80000000, 0xffffffff };
                    try set(&words, allocator, pos, boundaries[@intCast(rng.below(boundaries.len))]);
                },
                3 => {
                    const adjust: u32 = @intCast(1 + rng.below(16));
                    try set(&words, allocator, pos, if (prev) |word| word +% adjust else 0);
                },
                4 => {
                    const adjust: u32 = @intCast(1 + rng.below(16));
                    try set(&words, allocator, pos, if (prev) |word| word -% adjust else 0);
                },
                5 => try set(&words, allocator, pos, (prev orelse 0) ^ (@as(u32, 1) << @as(u5, @intCast(rng.below(32))))),
                6 => @memset(words.items[pos..][0..span], 0),
                7 => try words.replaceRange(allocator, pos, span, &.{}),
                8 => {
                    var duplicate: [16]u32 = undefined;
                    @memcpy(duplicate[0..span], words.items[pos..][0..span]);
                    try words.insertSlice(allocator, pos, duplicate[0..span]);
                },
                9 => try words.replaceRange(allocator, pos, words.items.len - pos, other_words[@min(pos, other_words.len)..]),
                10 => {
                    const direction: i64 = if (rng.below(2) == 0) -1 else 1;
                    const signed: i32 = @bitCast(@as(u32, @truncate(candidate.size)));
                    const bound: f64 = @floatFromInt(1 + (signed >> 1));
                    const draw: f64 = @floatFromInt(rng.next());
                    const offset: i64 = @intFromFloat(@floor(draw / 0x100000000 * bound));
                    const size: i64 = @intCast(candidate.size);
                    candidate.size = @intCast(std.math.clamp(size + direction * (1 + offset), 0, @as(i64, @intCast(search.generator.size))));
                },
                11 => candidate.null_prototype = !candidate.null_prototype,
                12 => {
                    const bias: i8 = @intCast(candidate.bias);
                    candidate.bias = @intCast(std.math.clamp(bias + (if (rng.below(2) == 0) @as(i8, -1) else 1), 2, 6));
                },
                13 => candidate.generation.key = rng.next(),
                else => return error.Execution,
            }
            selected.words = words.items[0..@min(words.items.len, maximum)];
        }
        return candidate;
    }
};

fn pairId(id: u32, count: usize) u32 {
    return tape.mix32(id ^ ((bucket(count) + 1) *% 0x9e3779b9));
}

fn set(words: *std.ArrayList(u32), allocator: Allocator, pos: usize, word: u32) Allocator.Error!void {
    if (pos == words.items.len) return words.append(allocator, word);
    words.items[pos] = word;
}

test "fuzz mutation truncates an oversized parent to the pinned tape width" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const words = try allocator.alloc(u32, 5000);
    @memset(words, 0x12345678);
    const parent: replay.Case = .{
        .size = 32,
        .bias = 2,
        .null_prototype = false,
        .generation = .{ .key = 5, .words = words },
        .schedule = .{ .key = 9 },
    };
    var search: Search = .{
        .allocator = allocator,
        .generator = try .init(.{ .number = 42 }, 100),
        .limits = .{},
        .max_inputs = 2,
        .max_words = 8192,
        .max_corpus_words = 8192,
    };
    try search.entries.append(allocator, .{ .case = parent, .length = words.len });
    const mutated = try search.mutate(allocator, parent);
    try std.testing.expect(mutated.generation.words.len <= 4096);
    try std.testing.expectEqual(@as(usize, 5000), parent.generation.words.len);
    try std.testing.expect(std.mem.allEqual(u32, parent.generation.words, 0x12345678));
}
