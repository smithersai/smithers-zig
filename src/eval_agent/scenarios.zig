//! The pinned fixed suite's names and declared behavior, independent of captures.
const std = @import("std");
const observation = @import("observation.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Text = []const u8;

pub const suite_name = "flows-agent";
pub const declared_suite_name = "agent";
pub const target_name = "evals/agent/subject";
pub const scorer_id = "evals/agent/suite/behaviour";
pub const scorer_name = "evals/agent/behaviour";
pub const scorer_version = "1";
pub const step_prefix = "evals/agent:";

const Expected = union(enum) { text: Text, review: struct { approved: bool, issues: []const Text }, failure: Text };

pub const Scenario = struct {
    name: Text,
    summary: Text,
    expected: Expected,
    model_calls: u32,
    flow_calls: []const Text = &.{},
    required_failure_code: ?Text = null,

    pub fn expectedObservation(scenario: Scenario, arena: Allocator) Allocator.Error!observation.Observation {
        return .{
            .model_calls = scenario.model_calls,
            .flow_calls = scenario.flow_calls,
            .outcome = switch (scenario.expected) {
                .text => |text| .{ .answer = .{ .string = text } },
                .failure => |tag| .{ .failure = tag },
                .review => |value| blk: {
                    var issue_list = try std.json.Array.initCapacity(arena, value.issues.len);
                    for (value.issues) |issue| issue_list.appendAssumeCapacity(.{ .string = issue });
                    var data: std.json.ObjectMap = .empty;
                    try data.ensureTotalCapacity(arena, 2);
                    data.putAssumeCapacity("approved", .{ .bool = value.approved });
                    data.putAssumeCapacity("issues", .{ .array = issue_list });
                    break :blk .{ .answer = Json{ .object = data } };
                },
            },
        };
    }
};

const harness = "/harness/HarnessError";
const approval = "approval_unavailable";
const reading = [_]Text{ "probe:reading", "probe:reading", "probe:demanded", "probe:demanded" };
const inspection = [_]Text{ "probe:memory", "probe:bash", "probe:ls" };

pub const cases = [_]Scenario{
    .{
        .name = "structured-output-decode",
        .summary = "A well-formed answer satisfies the declared output shape in one call.",
        .expected = .{ .review = .{ .approved = true, .issues = &.{} } },
        .model_calls = 1,
    },
    .{
        .name = "structured-output-from-prose",
        .summary = "A structured answer surrounded by prose decodes without a correction.",
        .expected = .{ .review = .{ .approved = false, .issues = &.{"missing test"} } },
        .model_calls = 1,
    },
    .{
        .name = "correction-reprompt-recovers",
        .summary = "One correction recovers a malformed answer.",
        .expected = .{ .review = .{ .approved = true, .issues = &.{} } },
        .model_calls = 2,
    },
    .{
        .name = "correction-budget-exhausted",
        .summary = "A second malformed answer exhausts the correction budget.",
        .expected = .{ .failure = "/harness/StructuredOutputFailure" },
        .model_calls = 2,
    },
    .{
        .name = "cell-calls-a-flow",
        .summary = "The answer incorporates the typed result of the echoed input.",
        .expected = .{ .review = .{ .approved = true, .issues = &.{"pong:one"} } },
        .model_calls = 1,
        .flow_calls = &.{"echo"},
    },
    .{
        .name = "read-only-cap-stops-a-reading-run",
        .summary = "The read-only limit issues its demand and then stops a run that keeps reading.",
        .expected = .{ .failure = harness },
        .model_calls = 4,
        .flow_calls = &reading,
    },
    .{
        .name = "sufficiency-signal-reaches-the-next-frame",
        .summary = "The next frame receives enough before-and-after evidence to finish.",
        .expected = .{ .text = "completed on the pair I was shown" },
        .model_calls = 4,
        .flow_calls = &.{ "check:one", "apply", "check" },
    },
    .{
        .name = "speculative-inspection-park-recovers-once",
        .summary = "An initial speculative park gets one turn to consume its captured output.",
        .expected = .{ .text = "continued from captured inspections" },
        .model_calls = 2,
        .flow_calls = &inspection,
    },
    .{
        .name = "second-speculative-inspection-park-fails",
        .summary = "A second speculative park exhausts the unattended recovery.",
        .expected = .{ .failure = harness },
        .model_calls = 2,
        .flow_calls = &(inspection ++ inspection),
        .required_failure_code = approval,
    },
    .{
        .name = "park-without-a-human-is-answered",
        .summary = "An unattended park returns the typed approval refusal in the first frame.",
        .expected = .{ .failure = harness },
        .model_calls = 1,
        .required_failure_code = approval,
    },
    .{
        .name = "park-every-frame-still-hits-the-read-only-cap",
        .summary = "An unattended park fails before the read-only demand can issue another frame.",
        .expected = .{ .failure = harness },
        .model_calls = 1,
        .required_failure_code = approval,
    },
    .{
        .name = "repl-realm-carries-a-binding-across-frames",
        .summary = "A value declared in one frame is available in the next.",
        .expected = .{ .text = "carried carried" },
        .model_calls = 2,
        .flow_calls = &.{ "probe:first", "probe:carried" },
    },
    .{
        .name = "repl-print-reaches-the-next-frame",
        .summary = "Printed output reaches the following frame.",
        .expected = .{ .text = "read my own print" },
        .model_calls = 2,
    },
    .{
        .name = "repl-completion-behind-a-guard",
        .summary = "A failed check and a successful replay permit completion in the same frame.",
        .expected = .{ .text = "verify a/b.py failed before the write and exits 0 after it" },
        .model_calls = 1,
        .flow_calls = &.{ "check", "apply", "check" },
    },
    .{
        .name = "repl-guard-that-does-not-fire-carries-on",
        .summary = "An already green baseline causes the guard to continue into a second frame.",
        .expected = .{ .text = "the baseline was already green" },
        .model_calls = 2,
        .flow_calls = &.{ "check:green", "apply", "check:green" },
    },
    .{
        .name = "checkpoint-mint-is-refused-catchably-without-a-store",
        .summary = "A missing checkpoint store yields a catchable boundary refusal.",
        .expected = .{ .text = "refused checkpoint_unavailable" },
        .model_calls = 1,
    },
    .{
        .name = "checkpoint-at-base-is-never-silently-ignored",
        .summary = "A request for the pinned base fails before any flow call if no tree is pinned.",
        .expected = .{ .text = "refused checkpoint_unavailable" },
        .model_calls = 1,
    },
    .{
        .name = "checkpoint-refuses-a-write-at-a-pinned-tree",
        .summary = "A write targeting the read-only checkpoint is refused before dispatch.",
        .expected = .{ .text = "refused checkpoint_readonly" },
        .model_calls = 1,
    },
    .{
        .name = "checkpoint-is-refused-by-a-host-that-pins-nothing",
        .summary = "The base handle remains visible when checkpoint creation is unavailable.",
        .expected = .{ .text = "{\"checkpoint\":\"base\"} checkpoint_unavailable" },
        .model_calls = 1,
    },
    .{
        .name = "repl-completion-stops-the-calls-after-it",
        .summary = "A completed frame suppresses all later boundary calls.",
        .expected = .{ .text = "sealed" },
        .model_calls = 1,
    },
    .{
        .name = "repl-read-only-cap-takes-ctx-justify",
        .summary = "The frame receives a read-only demand and can state a justification.",
        .expected = .{ .failure = harness },
        .model_calls = 4,
        .flow_calls = &reading,
    },
    .{
        .name = "max-frames-stops-the-run",
        .summary = "A noncompleting run stops at the frame budget with a typed failure.",
        .expected = .{ .failure = harness },
        .model_calls = 1,
    },
    .{
        .name = "seat-unresolved-is-typed",
        .summary = "An unresolved seat refuses before the model is called.",
        .expected = .{ .failure = "@smthrs/agent/Seat/SeatUnresolved" },
        .model_calls = 0,
    },
};

pub fn find(name: Text) ?Scenario {
    for (cases) |scenario| if (std.mem.eql(u8, name, scenario.name)) return scenario;
    return null;
}
