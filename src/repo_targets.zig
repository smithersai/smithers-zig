//! Deterministic workspace sources, default package targets, and review rubrics.
const std = @import("std");

pub const WorkspaceSources = @import("repo_targets/workspace.zig");
pub const Defaults = @import("repo_targets/defaults.zig");
pub const ReviewLint = @import("repo_targets/review.zig");
pub const Input = @import("repo_targets/model.zig").Input;
pub const Error = @import("repo_targets/model.zig").Error;

pub const BuildAndCheckTypeScriptPackage = Defaults.declare;
pub const smithersReviewPrompt = ReviewLint.smithersReviewPrompt;

pub fn ReviewDocsAgainstCode(allocator: std.mem.Allocator, name: []const u8, options: ReviewLint.Options) Error!ReviewLint.Target {
    return ReviewLint.declare(allocator, .docs_against_code, name, options);
}

pub fn ReviewJsdocAgainstCode(allocator: std.mem.Allocator, name: []const u8, options: ReviewLint.Options) Error!ReviewLint.Target {
    return ReviewLint.declare(allocator, .jsdoc_against_code, name, options);
}

pub fn ReviewTagsMigrationsAndKeys(allocator: std.mem.Allocator, name: []const u8, options: ReviewLint.Options) Error!ReviewLint.Target {
    return ReviewLint.declare(allocator, .tags_migrations_and_keys, name, options);
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("repo_targets/conformance.zig");
}
