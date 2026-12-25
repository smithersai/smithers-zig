//! Rows and outcomes recorded from @smthrs/plan-store at 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
//! `Plan.compile`, `Plan.append` and the store's own writes produced every byte.
const std = @import("std");

pub const Row = struct { id: []const u8, generation: i64, kind: []const u8, key: []const u8, json: []const u8 };

pub const plan_id = "pinned-rows";
pub const flow = "fixture";
pub const base_digest = "key1_a85582b0f3a201825273862f7629b05869c2dfd02de35a7835a48a08fd69500d";
pub const digest = "key1_b0972e4a9793c02c37c05c54e490d03bc5dda57e843ce4712cbca2645257f98f";
pub const generation = 1;
pub const rows = [_]Row{
    .{
        .id = "root",
        .generation = 0,
        .kind = "agent",
        .key = "key1_ccc51f7588e235206094d4fccf39892e35952d1f891e94a2574b09f40d90cf97",
        .json =
        \\{"id":"root","kind":"agent","key":"key1_ccc51f7588e235206094d4fccf39892e35952d1f891e94a2574b09f40d90cf97","material":{"version":"flows/key-material/v2","kind":"sealed","nondeterministic":true,"body":{"text":"naïve\n","n":1.5},"inputs":[{"_tag":"Literal","value":null}],"layers":["z","a"],"capabilities":[],"effects":{"reads":[{"_tag":"Filegroup","name":"src","entries":["src/a",{"_tag":"Glob","include":["lib/**"],"exclude":["lib/x"]}]}],"writes":[{"_tag":"TreeArtifact","path":"out"}],"removes":["old"],"boundaryMode":"expected"},"placement":{"pool":"a"}},"effects":{"reads":[{"_tag":"Filegroup","name":"src","entries":["src/a",{"_tag":"Glob","include":["lib/**"],"exclude":["lib/x"]}]}],"writes":[{"_tag":"TreeArtifact","path":"out"}],"removes":["old"],"boundaryMode":"expected"},"dependsOn":[],"conflicts":[],"strategy":"serialize","runtime":"delay-rebase","priority":-3,"generation":0}
        ,
    },
    .{
        .id = "peer",
        .generation = 0,
        .kind = "step",
        .key = "key1_c88910d575c0bee8fd953cc5c8c9f5a7a90220ac6b6772320c5e1066eb65b1bc",
        .json =
        \\{"id":"peer","kind":"step","key":"key1_c88910d575c0bee8fd953cc5c8c9f5a7a90220ac6b6772320c5e1066eb65b1bc","material":{"version":"flows/key-material/v2","kind":"sealed","body":null,"inputs":[{"_tag":"Ref","from":"root","path":["n"]}],"layers":[],"capabilities":[],"effects":{"reads":[],"writes":["out/log"],"boundaryMode":"hard"}},"effects":{"reads":[],"writes":["out/log"],"boundaryMode":"hard"},"dependsOn":["root"],"conflicts":[],"strategy":"lane","runtime":"stop-merge","priority":0,"generation":0}
        ,
    },
    .{
        .id = "late",
        .generation = 1,
        .kind = "step",
        .key = "key1_dbdc7a173f8100a94e1229b60217bfd010edbdbbbf739765d28f075fdb9f9b75",
        .json =
        \\{"id":"late","kind":"step","key":"key1_dbdc7a173f8100a94e1229b60217bfd010edbdbbbf739765d28f075fdb9f9b75","material":{"version":"flows/key-material/v2","kind":"sealed","body":"x","inputs":[{"_tag":"Pending","from":"peer"}],"layers":[],"capabilities":[],"effects":{"reads":[],"writes":[],"boundaryMode":"hard"}},"effects":{"reads":[],"writes":[],"boundaryMode":"hard"},"dependsOn":["peer"],"conflicts":[],"strategy":"serialize","runtime":"delay-rebase","priority":0,"generation":1}
        ,
    },
};

/// One sealed step under `flow`. A node key does not cover its plan id.
pub const single: Row = .{
    .id = "only",
    .generation = 0,
    .kind = "step",
    .key = "key1_cef60684d1ff9b8c244e49b25b1f880c3606e34ea46e879d5fe6aa0ed34292a1",
    .json =
    \\{"id":"only","kind":"step","key":"key1_cef60684d1ff9b8c244e49b25b1f880c3606e34ea46e879d5fe6aa0ed34292a1","material":{"version":"flows/key-material/v2","kind":"sealed","body":"x","inputs":[],"layers":[],"capabilities":[],"effects":{"reads":[],"writes":[],"boundaryMode":"hard"}},"effects":{"reads":[],"writes":[],"boundaryMode":"hard"},"dependsOn":[],"conflicts":[],"strategy":"serialize","runtime":"delay-rebase","priority":0,"generation":0}
    ,
};
pub const single_plan_id = "pinned-one";
pub const single_digest = "key1_064be7f5458376ed1924a754bfa632ea8e702ca7dec50a1450795b142788871d";

const node_message = "could not decode flows_plan_nodes row";
const plan_message = "stored plan failed integrity verification";

/// The single node after another writer touched its text. `Plan.PlanNode`
/// drops members it does not name, so only a null message reads back.
pub const Variant = struct { json: []const u8, message: ?[]const u8 = null };
pub const variants = [_]Variant{
    .{ .json = edited("{\"id\"", "{\"note\":\"kept by a newer writer\",\"id\"") },
    .{ .json = edited("\"priority\":0", "\"priority\":7,\"priority\":0") },
    .{ .json = edited("\"priority\":0", "\"priority\":-0.0e1") },
    .{ .json = edited("\"conflicts\":[]", "\"conflicts\" : [ ]\n") },
    .{ .json = edited("\"boundaryMode\":\"hard\"},\"dependsOn\"", "\"boundaryMode\":\"hard\",\"note\":1},\"dependsOn\"") },
    .{ .json = edited("\"body\":\"x\"", "\"body\":\"y\""), .message = plan_message },
    .{ .json = edited("\"effects\":{\"reads\":[]", "\"effects\":{\"note\":1,\"reads\":[]"), .message = plan_message },
    .{ .json = edited("\"priority\":0", "\"priority\":1"), .message = plan_message },
    .{ .json = edited("\"priority\":0", "\"priority\":0.5"), .message = node_message },
    .{ .json = edited("\"kind\":\"step\"", "\"kind\":\"robot\""), .message = node_message },
    .{ .json = edited(",\"runtime\":\"delay-rebase\"", ""), .message = node_message },
    .{ .json = edited("\"dependsOn\":[]", "\"dependsOn\":[\"\"]"), .message = node_message },
    .{ .json = "[]", .message = node_message },
};

/// Replaces the first occurrence, as the recording script did.
fn edited(comptime from: []const u8, comptime to: []const u8) []const u8 {
    comptime {
        @setEvalBranchQuota(10_000);
        const at = std.mem.indexOf(u8, single.json, from).?;
        return single.json[0..at] ++ to ++ single.json[at + from.len ..];
    }
}
