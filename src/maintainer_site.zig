//! Headless maintainer decision-queue reads and attachment admission.
pub const queue = @import("maintainer_site/queue.zig");
pub const files = @import("maintainer_site/files.zig");
pub const attachment = @import("maintainer_site/attachment.zig");
pub const receipts = @import("maintainer_site/receipts.zig");
pub const dates = @import("maintainer_site/dates.zig");
pub const Reader = queue.Reader;

test {
    _ = @import("maintainer_site/conformance.zig");
}
