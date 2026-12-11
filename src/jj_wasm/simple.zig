// SPDX-License-Identifier: Apache-2.0
//! Native Jujutsu SimpleBackend object storage and immutable snapshot reads.
pub const commit = @import("simple/commit.zig");
pub const object = @import("simple/object.zig");
pub const op_store = @import("simple/op_store.zig");
pub const store = @import("simple/store.zig");
pub const working_copy = @import("simple/working_copy.zig");

test {
    _ = store;
    _ = working_copy;
}
