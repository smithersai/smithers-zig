// SPDX-License-Identifier: Apache-2.0
//! Bounded journal format for the two native workspace-forget publications.
const std = @import("std");
const crypto = @import("../../crypto.zig");
const object = @import("object.zig");
const registry = @import("workspace_index_publish.zig");

const magic = "SMTHRS-JJ-WORKSPACE-FORGET\x00\x01";
const Id = object.Id;
const Hash = [32]u8;
const fixed_bytes = magic.len + 2 * @sizeOf(Id) + @sizeOf(Hash) + 2 * @sizeOf(u32);
const max_name_bytes = 64 * 1024;
pub const max_bytes = fixed_bytes + max_name_bytes + registry.max_index_bytes + @sizeOf(Hash);
pub const Error = std.mem.Allocator.Error || crypto.DigestError || error{InvalidWorkspaceForgetIntent};

pub const Intent = struct {
    before_head: Id,
    after_head: Id,
    checkout_hash: Hash,
    target: []const u8,
    registry_before: []const u8,

    pub fn encode(self: Intent, allocator: std.mem.Allocator, digest: crypto.Digest) Error![]u8 {
        try self.validate();
        const bytes = try allocator.alloc(u8, fixed_bytes + self.target.len + self.registry_before.len + @sizeOf(Hash));
        errdefer allocator.free(bytes);
        var cursor = bytes;
        put(&cursor, magic);
        put(&cursor, &self.before_head);
        put(&cursor, &self.after_head);
        put(&cursor, &self.checkout_hash);
        std.mem.writeInt(u32, cursor[0..4], @intCast(self.target.len), .little);
        std.mem.writeInt(u32, cursor[4..8], @intCast(self.registry_before.len), .little);
        cursor = cursor[8..];
        put(&cursor, self.target);
        put(&cursor, self.registry_before);
        cursor[0..@sizeOf(Hash)].* = try digest.hash(bytes[0 .. bytes.len - @sizeOf(Hash)]);
        return bytes;
    }

    /// The target and preimage borrow bytes from the caller's journal buffer.
    pub fn decode(bytes: []const u8, digest: crypto.Digest) Error!Intent {
        if (bytes.len < fixed_bytes + @sizeOf(Hash) or bytes.len > max_bytes or
            !std.mem.startsWith(u8, bytes, magic)) return error.InvalidWorkspaceForgetIntent;
        const data = bytes[0 .. bytes.len - @sizeOf(Hash)];
        const checksum = try digest.hash(data);
        if (!std.mem.eql(u8, &checksum, bytes[data.len..])) return error.InvalidWorkspaceForgetIntent;
        var cursor = data[magic.len..];
        const before = take(&cursor, @sizeOf(Id)).*;
        const after = take(&cursor, @sizeOf(Id)).*;
        const checkout = take(&cursor, @sizeOf(Hash)).*;
        const target_len = std.mem.readInt(u32, take(&cursor, 4), .little);
        const registry_len = std.mem.readInt(u32, take(&cursor, 4), .little);
        if (target_len > max_name_bytes or registry_len > registry.max_index_bytes or
            @as(usize, target_len) + registry_len != cursor.len) return error.InvalidWorkspaceForgetIntent;
        const intent: Intent = .{
            .before_head = before,
            .after_head = after,
            .checkout_hash = checkout,
            .target = cursor[0..target_len],
            .registry_before = cursor[target_len..],
        };
        try intent.validate();
        return intent;
    }

    fn validate(self: Intent) Error!void {
        if (std.mem.eql(u8, &self.before_head, &self.after_head) or
            std.mem.eql(u8, &self.before_head, &object.root_commit) or
            std.mem.eql(u8, &self.after_head, &object.root_commit) or
            self.target.len == 0 or self.target.len > max_name_bytes or
            self.registry_before.len > registry.max_index_bytes) return error.InvalidWorkspaceForgetIntent;
    }
};

fn put(cursor: *[]u8, bytes: []const u8) void {
    @memcpy(cursor.*[0..bytes.len], bytes);
    cursor.* = cursor.*[bytes.len..];
}

fn take(cursor: *[]const u8, comptime n: usize) *const [n]u8 {
    const bytes = cursor.*[0..n];
    cursor.* = cursor.*[n..];
    return bytes;
}
