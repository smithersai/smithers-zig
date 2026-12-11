//! Ask protocol, worker steering, and durable TUI session transport.
const std = @import("std");
const model = @import("tui_headless/model.zig");

pub const Ask = @import("tui_headless/ask.zig");
pub const Session = @import("tui_headless/session.zig");
pub const Steering = @import("tui_headless/steering.zig");
pub const Worker = @import("tui_headless/worker.zig");
pub const Clock = model.Clock;
pub const Host = model.Host;
pub const Turn = model.Turn;
pub const Boundary = model.Boundary;
pub const EventSink = model.EventSink;
pub const Error = model.Error;

test {
    std.testing.refAllDecls(@This());
    _ = @import("tui_headless/conformance.zig");
}
