//! ECMAScript regular expression whitespace and String.trim code points.
pub fn isSpace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}
