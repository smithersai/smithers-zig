//! Headless agent launch and run ownership over the native cell harness.
const session = @import("agent/session.zig");

pub const faults = @import("agent/faults.zig");
pub const markdown_cell = @import("agent/markdown_cell.zig");
pub const markdown_seat = @import("agent/markdown_seat.zig");
pub const markdown_action = @import("agent/markdown_action.zig");
pub const markdown_source = @import("agent/markdown_source.zig");
pub const memory_snapshot_recorder = @import("agent/memory_snapshot_recorder.zig");
pub const AgentSession = session.AgentSession;
pub const AgentSessionError = session.AgentSessionError;
pub const Launch = session.Launch;
pub const Acceptance = session.Acceptance;
pub const SeatResolver = session.SeatResolver;
pub const Seat = session.Seat;
pub const MarkdownPolicy = session.MarkdownPolicy;
pub const MarkdownIdentity = session.MarkdownIdentity;
pub const PrivateArchive = session.PrivateArchive;
pub const ScopedSeat = session.ScopedSeat;
pub const ScopedSeatRequest = session.ScopedSeatRequest;
pub const ScopedSeatResolver = session.ScopedSeatResolver;
pub const Renderer = session.Renderer;
pub const Claim = session.Claim;
pub const Progress = session.Progress;

test {
    _ = @import("agent/conformance.zig");
    _ = @import("agent/markdown_cell_conformance.zig");
    _ = markdown_seat;
    _ = markdown_source;
    _ = memory_snapshot_recorder;
    _ = @import("agent/markdown_seat_conformance.zig");
}
