//! Host-managed secrets for sandbox and flow-step egress.
pub const binding = @import("secrets/binding.zig");
pub const placeholder = @import("secrets/placeholder.zig");
pub const scrub = @import("secrets/scrub.zig");
pub const egress = @import("secrets/egress.zig");

test {
    _ = binding;
    _ = placeholder;
    _ = scrub;
    _ = egress;
}
