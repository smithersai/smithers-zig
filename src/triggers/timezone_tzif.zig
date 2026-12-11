//! Checked decoding of the POSIX-time form of IANA TZif (RFC 9636).
const std = @import("std");
const common = @import("common.zig");
const timezone = @import("timezone.zig");
const posix = @import("timezone_posix.zig");

const Allocator = std.mem.Allocator;
const Error = common.Error;
const Offset = timezone.Offset;
const header_len = 44;
pub const max_file_bytes = 1024 * 1024;
const max_transitions = 65_536;
const max_designations = 16_384;
const max_footer_bytes = 256;

pub const Data = struct {
    allocator: Allocator,
    initial: ?Offset,
    transitions: []Change,
    footer: ?posix.Rule,
    bounded_end: bool,

    const Change = struct { at_second: i64, offset: ?Offset };

    pub fn parse(allocator: Allocator, bytes: []const u8) Error!Data {
        if (bytes.len > max_file_bytes) return error.InvalidCron;
        const first = try Header.parse(bytes);
        const legacy = try Block.split(first, bytes[header_len..], 4);
        if (first.version == 0) {
            if (legacy.tail.len != 0) return error.InvalidCron;
            return fromBlock(allocator, first, legacy, 4, null);
        }

        const modern = try Header.parse(legacy.tail);
        if (modern.version != first.version) return error.InvalidCron;
        const block = try Block.split(modern, legacy.tail[header_len..], 8);
        const footer = try footerRule(block.tail, modern.version);
        return fromBlock(allocator, modern, block, 8, footer);
    }

    pub fn deinit(data: *Data) void {
        data.allocator.free(data.transitions);
        data.* = undefined;
    }

    pub fn zone(data: *Data) timezone.Zone {
        return .{ .service = .{ .context = data, .offset = lookup } };
    }

    pub fn offsetAt(data: *const Data, second: i64) Error!Offset {
        if (@abs(second) > posix.supported_second) return error.InvalidCron;
        const transitions = data.transitions;
        if (transitions.len == 0 or second >= transitions[transitions.len - 1].at_second) {
            if (data.footer) |footer| return footer.offsetAt(second);
            if (transitions.len > 0 and data.bounded_end) return error.InvalidCron;
        }
        var lo: usize = 0;
        var hi = transitions.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (transitions[mid].at_second <= second) lo = mid + 1 else hi = mid;
        }
        const offset = if (lo == 0) data.initial else transitions[lo - 1].offset;
        return offset orelse error.InvalidCron;
    }

    fn lookup(context: ?*anyopaque, second: i64) Error!Offset {
        const data: *const Data = @ptrCast(@alignCast(context orelse return error.InvalidCron));
        return data.offsetAt(second);
    }

    fn fromBlock(allocator: Allocator, header: Header, block: Block, comptime width: usize, footer: ?posix.Rule) Error!Data {
        // Leap-aware TZif files have a different timeline from Effect and JS.
        if (header.leaps != 0) return error.InvalidCron;
        var types: [256]?Offset = undefined;
        for (0..header.types) |index| {
            const record = block.types[index * 6 ..][0..6];
            const offset = std.mem.readInt(i32, record[0..4], .big);
            if (@abs(offset) > common.seconds_per_day or record[4] > 1 or record[5] >= block.designations.len)
                return error.InvalidCron;
            const tail = block.designations[record[5]..];
            const end = std.mem.indexOfScalar(u8, tail, 0) orelse return error.InvalidCron;
            types[index] = if (std.mem.eql(u8, tail[0..end], "-00")) null else offset;
        }
        for (block.standard, 0..) |indicator, index| {
            if (indicator > 1 or (block.ut.len != 0 and block.ut[index] == 1 and indicator == 0)) return error.InvalidCron;
        }
        for (block.ut) |indicator| {
            if (indicator > 1 or (indicator != 0 and block.standard.len == 0)) return error.InvalidCron;
        }

        const transitions = try allocator.alloc(Change, header.times);
        errdefer allocator.free(transitions);
        for (transitions, block.indexes, 0..) |*entry, type_index, index| {
            if (type_index >= header.types) return error.InvalidCron;
            const wire = block.times[index * width ..][0..width];
            const at: i64 = if (width == 8) std.mem.readInt(i64, wire, .big) else std.mem.readInt(i32, wire, .big);
            if (index > 0 and at <= transitions[index - 1].at_second) return error.InvalidCron;
            entry.* = .{ .at_second = at, .offset = types[type_index] };
        }
        if (transitions.len != 0) if (footer) |rule| {
            const last = transitions[transitions.len - 1];
            if (@abs(last.at_second) <= posix.supported_second and last.offset != try rule.offsetAt(last.at_second))
                return error.InvalidCron;
        };
        return .{ .allocator = allocator, .initial = types[0], .transitions = transitions, .footer = footer, .bounded_end = header.version != 0 and footer == null };
    }
};

const Header = struct {
    version: u8,
    ut: usize,
    standard: usize,
    leaps: usize,
    times: usize,
    types: usize,
    designations: usize,

    fn parse(bytes: []const u8) Error!Header {
        if (bytes.len < header_len or !std.mem.eql(u8, bytes[0..4], "TZif")) return error.InvalidCron;
        const version = bytes[4];
        if (version != 0 and version != '2' and version != '3' and version != '4') return error.InvalidCron;
        const header: Header = .{
            .version = version,
            .ut = std.mem.readInt(u32, bytes[20..24], .big),
            .standard = std.mem.readInt(u32, bytes[24..28], .big),
            .leaps = std.mem.readInt(u32, bytes[28..32], .big),
            .times = std.mem.readInt(u32, bytes[32..36], .big),
            .types = std.mem.readInt(u32, bytes[36..40], .big),
            .designations = std.mem.readInt(u32, bytes[40..44], .big),
        };
        if (header.types == 0 or header.types > 256 or header.times > max_transitions or
            header.designations == 0 or header.designations > max_designations or header.leaps > max_transitions or
            (header.ut != 0 and header.ut != header.types) or (header.standard != 0 and header.standard != header.types))
            return error.InvalidCron;
        return header;
    }
};

const Block = struct {
    times: []const u8,
    indexes: []const u8,
    types: []const u8,
    designations: []const u8,
    standard: []const u8,
    ut: []const u8,
    tail: []const u8,

    fn split(header: Header, bytes: []const u8, width: usize) Error!Block {
        const end_times = header.times * width;
        const end_indexes = end_times + header.times;
        const end_types = end_indexes + header.types * 6;
        const end_designations = end_types + header.designations;
        const end_leaps = end_designations + header.leaps * (width + 4);
        const end_standard = end_leaps + header.standard;
        const end_ut = end_standard + header.ut;
        if (bytes.len < end_ut) return error.InvalidCron;
        return .{
            .times = bytes[0..end_times],
            .indexes = bytes[end_times..end_indexes],
            .types = bytes[end_indexes..end_types],
            .designations = bytes[end_types..end_designations],
            .standard = bytes[end_leaps..end_standard],
            .ut = bytes[end_standard..end_ut],
            .tail = bytes[end_ut..],
        };
    }
};

fn footerRule(bytes: []const u8, version: u8) Error!?posix.Rule {
    if (bytes.len < 2 or bytes.len > max_footer_bytes + 2 or bytes[0] != '\n' or bytes[bytes.len - 1] != '\n')
        return error.InvalidCron;
    if (bytes.len == 2) return null;
    return try posix.Rule.parse(bytes[1 .. bytes.len - 1], version >= '3');
}
