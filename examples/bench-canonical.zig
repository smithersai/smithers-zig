const std = @import("std");
const canonical = @import("smithers").canonical;

pub fn main(init: std.process.Init) !void {
    for ([_]usize{ 32, 1024 }) |count| {
        var input: std.Io.Writer.Allocating = .init(init.gpa);
        defer input.deinit();
        var expected: std.Io.Writer.Allocating = .init(init.gpa);
        defer expected.deinit();

        try input.writer.writeByte('[');
        try expected.writer.writeByte('[');
        for (0..count) |i| {
            if (i != 0) {
                try input.writer.writeByte(',');
                try expected.writer.writeByte(',');
            }
            try input.writer.print(
                \\{{"step": {d}, "input": {{"title": "雪", "enabled": true}}, "deps": [1, 2]}}
            , .{i});
            try expected.writer.print(
                \\{{"deps":[1,2],"input":{{"enabled":true,"title":"雪"}},"step":{d}}}
            , .{i});
        }
        try input.writer.writeByte(']');
        try expected.writer.writeByte(']');

        var samples: [9]u64 = undefined;
        var capacity: usize = 0;
        for (0..samples.len + 1) |i| {
            var arena = std.heap.ArenaAllocator.init(init.gpa);
            defer arena.deinit();
            const start = std.Io.Clock.awake.now(init.io);
            const parsed = try canonical.parseDocument(arena.allocator(), input.written());
            defer parsed.deinit();
            const bytes = try canonical.serialize(arena.allocator(), parsed.value);
            const elapsed = start.durationTo(std.Io.Clock.awake.now(init.io));
            if (!std.mem.eql(u8, bytes, expected.written())) return error.UnexpectedCanonicalJson;
            if (i != 0) samples[i - 1] = @intCast(elapsed.nanoseconds);
            capacity = @max(capacity, arena.queryCapacity());
        }
        std.mem.sort(u64, &samples, {}, std.sort.asc(u64));
        std.debug.print("steps={d} input_bytes={d} arena_bytes={d} median_ns={d} samples_ns={any}\n", .{
            count, input.written().len, capacity, samples[samples.len / 2], samples,
        });
    }
}
