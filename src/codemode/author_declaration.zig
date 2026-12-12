//! The declaration shared by author discovery, permissions, and durable call keys.
const crypto = @import("../crypto.zig");

pub const name = "author";
pub const description = "Author the successor flow script from the context the caller built";
pub const capability = "model:call:author";

pub fn digest(digester: crypto.Digest) crypto.DigestError![64]u8 {
    // These ASCII literal fields are already in RFC 8785 key order.
    return digester.digest("{\"description\":\"" ++ description ++ "\",\"name\":\"" ++ name ++ "\"}");
}
