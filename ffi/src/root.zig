// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native Smithers FFI components under the upstream crate's license.
pub const atomic_protocol = @import("atomic_protocol.zig");
pub const fuzz = @import("fuzz.zig");
pub const status_abi = @import("status_abi.zig");
pub const working_status = @import("working_status.zig");

test {
    _ = atomic_protocol;
    _ = fuzz;
    _ = status_abi;
    _ = working_status;
}
