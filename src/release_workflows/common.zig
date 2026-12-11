//! Stable native failure names for the release workflow's typed refusals.
const std = @import("std");

pub const ReleaseError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidVersion,
    InvalidReleaseInput,
    SourceUnavailable,
    SourceChanged,
    BranchRequired,
    DirtySource,
    VersionNotPrepared,
    ReleaseAnchorNotAncestor,
    InvalidReleaseManifest,
    RosterMismatch,
    LocalIntegrityMismatch,
    SmokeEvidenceMismatch,
    GateEvidenceMismatch,
    RegistryUnavailable,
    RegistryIntegrityMismatch,
    NewNameRefused,
    ReleaseVersionsPending,
    MaintainerPublicationDisabled,
    InvalidMaintainerRelease,
};

pub fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

pub fn lowerHex(value: []const u8) bool {
    for (value) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub fn revision(value: []const u8) bool {
    return (value.len == 40 or value.len == 64) and lowerHex(value);
}

pub fn text(value: []const u8, maximum: usize) bool {
    if (value.len == 0 or value.len > maximum or !std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |byte| if (byte < ' ' or byte == 0x7f) return false;
    return true;
}
