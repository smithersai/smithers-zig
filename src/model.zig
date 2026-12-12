//! Provider-neutral model APIs with deployment-owned HTTP, authentication, and authority.
const std = @import("std");
pub const affinity = @import("model/affinity.zig");
pub const anthropic = @import("model/anthropic.zig");
pub const catalog = @import("model/catalog.zig");
pub const classifier = @import("model/classifier.zig");
pub const endpoint = @import("model/endpoint.zig");
pub const evaluator = @import("model/evaluator.zig");
pub const evaluator_backup = @import("model/evaluator_backup.zig");
pub const evaluator_gateway = @import("model/evaluator_gateway.zig");
pub const evaluator_seat = @import("model/evaluator_seat.zig");
pub const failure = @import("model/failure.zig");
pub const failure_copy = @import("model/failure_copy.zig");
pub const framing = @import("model/framing.zig");
pub const gemini = @import("model/gemini.zig");
pub const openai_chat = @import("model/openai_chat.zig");
pub const openai_responses = @import("model/openai_responses.zig");
pub const pricing = @import("model/pricing.zig");
pub const retry = @import("model/retry.zig");
pub const route = @import("model/route.zig");
pub const settled_message = @import("model/settled_message.zig");
pub const timing = @import("model/timing.zig");
pub const Model = route.Model;
pub const ModelError = failure.ModelError;
pub const ModelErrorCode = failure.ModelErrorCode;

test {
    _ = affinity;
    _ = anthropic;
    _ = catalog;
    _ = classifier;
    _ = endpoint;
    _ = evaluator;
    _ = evaluator_backup;
    _ = evaluator_gateway;
    _ = evaluator_seat;
    _ = failure;
    _ = failure_copy;
    _ = framing;
    _ = gemini;
    _ = openai_chat;
    _ = openai_responses;
    _ = pricing;
    _ = retry;
    _ = route;
    _ = settled_message;
    _ = timing;
}
