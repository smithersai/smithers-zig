// SPDX-License-Identifier: Apache-2.0
//! Stable field encodings from jj-core content_hash.rs.
const std = @import("std");
const Blake2b512 = std.crypto.hash.blake2.Blake2b512;

pub const Hash = struct {
    state: Blake2b512 = .init(.{}),

    pub fn int(hash: *Hash, comptime T: type, value: T) void {
        var encoded: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &encoded, value, .little);
        hash.state.update(&encoded);
    }

    pub fn count(hash: *Hash, count_value: usize) void {
        hash.int(u64, @intCast(count_value));
    }

    pub fn bytes(hash: *Hash, value: []const u8) void {
        hash.count(value.len);
        hash.state.update(value);
    }

    pub fn some(hash: *Hash, present: bool) void {
        hash.int(u32, @intFromBool(present));
    }

    pub fn finish(hash: *Hash) [64]u8 {
        return hash.state.finalResult();
    }
};
