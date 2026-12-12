//! Escaped quotes and brackets shared by contextual and streaming redaction.
const Error = error{RedactionLimitExceeded};
pub const Open = struct { close: u8, depth: ?usize = null, string: ?usize = null };

pub fn Stack(comptime capacity: usize) type {
    return struct {
        entries: [capacity]Open = undefined,
        len: usize = 0,
        slashes: usize = 0,

        pub fn track(stack: *@This(), text: []const u8) Error!void {
            for (text) |byte| {
                const slashes = stack.slashes;
                stack.slashes = if (byte == '\\') slashes +| 1 else 0;
                if (isQuote(byte)) {
                    const inner = stack.stringIndex();
                    if (inner) |index| {
                        if (stack.entries[index].close != byte) continue;
                        var candidate: ?usize = index;
                        while (candidate) |entry| {
                            const opened = stack.entries[entry];
                            const depth = opened.depth orelse return error.RedactionLimitExceeded;
                            if (slashes % (2 *| (depth + 1)) == depth) {
                                stack.len = entry;
                                break;
                            }
                            candidate = if (entry == 0) null else stack.entries[entry - 1].string;
                        }
                        if (candidate != null) continue;
                    }
                    // Each nested string doubles escaping. The trailing one
                    // bits recover the escape depth from a backslash run.
                    const depth = (slashes ^ (slashes +% 1)) >> 1;
                    try stack.push(.{ .close = byte, .depth = depth, .string = stack.len });
                    continue;
                }
                if (closer(byte)) |close| {
                    try stack.push(.{ .close = close, .string = stack.stringIndex() });
                } else if (stack.top()) |entry| {
                    if (entry.depth == null and entry.close == byte) stack.len -= 1;
                }
            }
        }

        fn push(stack: *@This(), open: Open) Error!void {
            if (stack.len == capacity) return error.RedactionLimitExceeded;
            stack.entries[stack.len] = open;
            stack.len += 1;
        }

        pub fn top(stack: *const @This()) ?Open {
            if (stack.len == 0) return null;
            return stack.entries[stack.len - 1];
        }

        fn stringIndex(stack: *const @This()) ?usize {
            const entry = stack.top() orelse return null;
            return entry.string;
        }

        pub fn stringContext(stack: *const @This()) ?Open {
            const index = stack.stringIndex() orelse return null;
            return stack.entries[index];
        }
    };
}

pub fn isQuote(byte: u8) bool {
    return byte == '"' or byte == '\'' or byte == '`';
}

pub fn closer(byte: u8) ?u8 {
    return switch (byte) {
        '{' => '}',
        '[' => ']',
        '(' => ')',
        else => null,
    };
}
