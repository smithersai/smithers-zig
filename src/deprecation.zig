//! The unscoped 1.0 Smithers migration notice.
const std = @import("std");

pub const notice =
    "smthrs 1.0 is a migration notice, not a runtime.\n" ++
    "Smithers 1.0 ships as @smthrs/* packages. Install @smthrs/flows (authoring and engine)\n" ++
    "and @smthrs/cli (the `smthrs` command), then run `smthrs migrate` in a 0.x project.\n" ++
    "Migration guide: https://smithers.sh/migration/1.0";

pub const MigrationError = error{MigrationRequired};

/// A native loader calling the retired facade receives its typed refusal.
pub fn load() MigrationError!void {
    return error.MigrationRequired;
}

pub fn writeNotice(writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.writeAll(notice);
    try writer.writeByte('\n');
}

test "the retired facade reports its pinned four-line notice" {
    try std.testing.expectError(error.MigrationRequired, load());
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, notice, "\n"));
    try std.testing.expect(std.mem.endsWith(u8, notice, "https://smithers.sh/migration/1.0"));
}
