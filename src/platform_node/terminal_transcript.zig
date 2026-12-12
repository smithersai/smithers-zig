//! Byte offsets and bounded retention for one attached terminal's output.
const std = @import("std");

const Allocator = std.mem.Allocator;

pub const Page = struct { offset: u64, next: u64, gap: bool, data: []const u8 };

pub const Transcript = struct {
    buffer: []u8,
    end: u64 = 0,

    pub fn init(allocator: Allocator, capacity: usize) Allocator.Error!Transcript {
        return .{ .buffer = try allocator.alloc(u8, capacity) };
    }

    pub fn deinit(transcript: *Transcript, allocator: Allocator) void {
        allocator.free(transcript.buffer);
        transcript.* = undefined;
    }

    pub fn append(transcript: *Transcript, bytes: []const u8) error{ResourceLimit}!void {
        const end = std.math.add(u64, transcript.end, bytes.len) catch return error.ResourceLimit;
        if (transcript.buffer.len != 0) {
            const tail = bytes[bytes.len -| transcript.buffer.len..];
            const slot: usize = @intCast((end - tail.len) % transcript.buffer.len);
            const first = @min(tail.len, transcript.buffer.len - slot);
            @memcpy(transcript.buffer[slot..][0..first], tail[0..first]);
            @memcpy(transcript.buffer[0 .. tail.len - first], tail[first..]);
        }
        transcript.end = end;
    }

    /// The returned bytes borrow the supplied output buffer, even across wraps.
    pub fn page(transcript: Transcript, after: u64, output: []u8) error{InvalidCursor}!Page {
        if (after > transcript.end) return error.InvalidCursor;
        const start = @max(after, transcript.end -| transcript.buffer.len);
        const count: usize = @intCast(@min(output.len, transcript.end - start));
        if (count != 0) {
            const slot: usize = @intCast(start % transcript.buffer.len);
            const first = @min(count, transcript.buffer.len - slot);
            @memcpy(output[0..first], transcript.buffer[slot..][0..first]);
            @memcpy(output[first..count], transcript.buffer[0 .. count - first]);
        }
        return .{ .offset = start, .next = start + count, .gap = start != after, .data = output[0..count] };
    }
};
