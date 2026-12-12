//! Durable private copy-back plans. The workspace controller authenticates
//! records through its pinned journal directory and the completion marker.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const fs = @import("step_boundary_native_fs.zig");
const wire = @import("step_boundary_tree_receipt_wire.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || crypto.DigestError || error{ InvalidCopyBackTicket, CopyBackLimit };
pub const MaxPaths = 4096;
pub const MaxBytes = 2 * 1024 * 1024;
const Stamp = wire.Stamp;
const version = "SMCOPY01";
const header_bytes = version.len + 64 * 3 + 8 * 3 + 2;
const row_bytes = 2 + 1 + 32 * 2;

pub const Record = struct {
    path: []const u8,
    before: ?[32]u8,
    after: ?[32]u8,
    executable: bool,

    pub fn installation(item: Record) wire.Installation {
        return .{ .path = item.path, .before = item.before, .after = item.after };
    }
};

pub const Plan = struct {
    dispatch: Stamp,
    mediation: Stamp,
    manifest: Stamp,
    destination: fs.Identity,
    records: []const Record,

    pub fn id(plan: Plan, digest: crypto.Digest) Error!Stamp {
        return identify(digest, plan.dispatch, plan.mediation, plan.manifest);
    }

    pub fn installations(plan: Plan, allocator: Allocator) Allocator.Error![]wire.Installation {
        const entries = try allocator.alloc(wire.Installation, plan.records.len);
        for (entries, plan.records) |*entry, record| entry.* = record.installation();
        return entries;
    }

    pub fn encode(plan: Plan, allocator: Allocator) Error![]u8 {
        if (plan.records.len > MaxPaths) return error.CopyBackLimit;
        var size: usize = header_bytes;
        var previous: ?[]const u8 = null;
        for (plan.records) |entry| {
            try validateRecord(entry, previous);
            size += row_bytes + entry.path.len;
            if (size > MaxBytes) return error.CopyBackLimit;
            previous = entry.path;
        }
        const bytes = try allocator.alloc(u8, size);
        var offset: usize = 0;
        copyTo(bytes, &offset, version);
        copyTo(bytes, &offset, &plan.dispatch);
        copyTo(bytes, &offset, &plan.mediation);
        copyTo(bytes, &offset, &plan.manifest);
        for ([_]u64{ plan.destination.device, plan.destination.mount, plan.destination.inode }) |field| {
            std.mem.writeInt(u64, bytes[offset..][0..8], field, .little);
            offset += 8;
        }
        std.mem.writeInt(u16, bytes[offset..][0..2], @intCast(plan.records.len), .little);
        offset += 2;
        for (plan.records) |entry| {
            std.mem.writeInt(u16, bytes[offset..][0..2], @intCast(entry.path.len), .little);
            offset += 2;
            bytes[offset] = @as(u8, @intFromBool(entry.before != null)) |
                (@as(u8, @intFromBool(entry.after != null)) << 1) |
                (@as(u8, @intFromBool(entry.executable)) << 2);
            offset += 1;
            copyTo(bytes, &offset, &(entry.before orelse @as([32]u8, @splat(0))));
            copyTo(bytes, &offset, &(entry.after orelse @as([32]u8, @splat(0))));
            copyTo(bytes, &offset, entry.path);
        }
        return bytes;
    }

    /// The result borrows path storage from the caller's durable bytes.
    pub fn decode(allocator: Allocator, bytes: []const u8) Error!Plan {
        if (bytes.len > MaxBytes) return error.CopyBackLimit;
        if (bytes.len < header_bytes or !std.mem.eql(u8, version, bytes[0..version.len])) return error.InvalidCopyBackTicket;
        var offset: usize = version.len;
        const dispatch = bytes[offset..][0..64].*;
        offset += 64;
        const mediation = bytes[offset..][0..64].*;
        offset += 64;
        const manifest = bytes[offset..][0..64].*;
        offset += 64;
        for ([_]Stamp{ dispatch, mediation, manifest }) |stamp| _ = crypto.parseDigest(&stamp) catch return error.InvalidCopyBackTicket;
        const root: fs.Identity = .{
            .device = std.mem.readInt(u64, bytes[offset..][0..8], .little),
            .mount = std.mem.readInt(u64, bytes[offset + 8 ..][0..8], .little),
            .inode = std.mem.readInt(u64, bytes[offset + 16 ..][0..8], .little),
        };
        offset += 24;
        const count = std.mem.readInt(u16, bytes[offset..][0..2], .little);
        offset += 2;
        if (count > MaxPaths or count > (bytes.len - offset) / row_bytes or root.inode == 0) return error.InvalidCopyBackTicket;
        const records = try allocator.alloc(Record, count);
        errdefer allocator.free(records);
        var previous: ?[]const u8 = null;
        for (records) |*entry| {
            if (bytes.len - offset < row_bytes) return error.InvalidCopyBackTicket;
            const size = std.mem.readInt(u16, bytes[offset..][0..2], .little);
            const flags = bytes[offset + 2];
            const before = bytes[offset + 3 ..][0..32].*;
            const after = bytes[offset + 35 ..][0..32].*;
            offset += row_bytes;
            if (size > bytes.len - offset or flags > 7 or
                (flags & 1 == 0 and !std.mem.allEqual(u8, &before, 0)) or
                (flags & 2 == 0 and !std.mem.allEqual(u8, &after, 0))) return error.InvalidCopyBackTicket;
            entry.* = .{
                .path = bytes[offset..][0..size],
                .before = if (flags & 1 != 0) before else null,
                .after = if (flags & 2 != 0) after else null,
                .executable = flags & 4 != 0,
            };
            try validateRecord(entry.*, previous);
            previous = entry.path;
            offset += size;
        }
        if (offset != bytes.len) return error.InvalidCopyBackTicket;
        return .{ .dispatch = dispatch, .mediation = mediation, .manifest = manifest, .destination = root, .records = records };
    }
};

pub fn identify(digest: crypto.Digest, dispatch: Stamp, mediation: Stamp, manifest: Stamp) Error!Stamp {
    return digest.digest("native-step-copy-back-plan/v1" ++ dispatch ++ mediation ++ manifest);
}

pub fn stageName(digest: crypto.Digest, label: enum { plan, completed, leaf }, id: Stamp, suffix: []const u8) Error!Stamp {
    var buffer: [4096 + 128]u8 = undefined;
    const bytes = std.fmt.bufPrint(&buffer, "native-step-copy-back-stage/v1:{s}:{s}:{s}", .{ @tagName(label), &id, suffix }) catch return error.CopyBackLimit;
    return digest.digest(bytes);
}

pub fn validPath(path: []const u8) bool {
    if (!fs.validPath(path) or !std.unicode.utf8ValidateSlice(path)) return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| if (std.ascii.eqlIgnoreCase(part, ".smithers-workspace-lock")) return false;
    return true;
}

fn validateRecord(entry: Record, previous: ?[]const u8) Error!void {
    if (!validPath(entry.path) or (entry.before == null and entry.executable)) return error.InvalidCopyBackTicket;
    if (previous) |last| if (!canonical.utf16LessThan(last, entry.path)) return error.InvalidCopyBackTicket;
}

fn copyTo(bytes: []u8, offset: *usize, part: []const u8) void {
    @memcpy(bytes[offset.*..][0..part.len], part);
    offset.* += part.len;
}

pub fn address(digest: [32]u8) artifacts.Digest {
    return .{ .bytes = digest };
}
