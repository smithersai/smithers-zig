//! Pinned Smithers rate cards from agent/model/src/internal/prices.generated.ts.
const std = @import("std");
const pricing = @import("pricing.zig");

pub const table = std.StaticStringMap(pricing.Price).initComptime(.{
    .{ "claude-fable-5", pricing.Price{
        .rates = .{ .input = 10, .cache_read = 1, .cache_write = 12.5, .output = 50, .cache_write_1h = 20 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-fable-5-1", pricing.Price{
        .rates = .{ .input = 10, .cache_read = 0.25, .cache_write = 12.5, .output = 50, .cache_write_1h = 20 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-haiku-4-5", pricing.Price{
        .rates = .{ .input = 1, .cache_read = 0.1, .cache_write = 1.25, .output = 5, .cache_write_1h = 2 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-opus-4-6", pricing.Price{
        .rates = .{ .input = 5, .cache_read = 0.5, .cache_write = 6.25, .output = 25, .cache_write_1h = 10 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-opus-4-7", pricing.Price{
        .rates = .{ .input = 5, .cache_read = 0.5, .cache_write = 6.25, .output = 25, .cache_write_1h = 10 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-opus-4-8", pricing.Price{
        .rates = .{ .input = 5, .cache_read = 0.5, .cache_write = 6.25, .output = 25, .cache_write_1h = 10 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-opus-5", pricing.Price{
        .rates = .{ .input = 5, .cache_read = 0.5, .cache_write = 6.25, .output = 25, .cache_write_1h = 10 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-opus-5-5", pricing.Price{
        .rates = .{ .input = 4, .cache_read = 0.2, .cache_write = 5, .output = 20, .cache_write_1h = 8 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-sonnet-4-5", pricing.Price{
        .rates = .{ .input = 3, .cache_read = 0.3, .cache_write = 3.75, .output = 15, .cache_write_1h = 6 },
        .provider = "anthropic",
        .context = .tiered,
        .long_context = .{ .from_tokens = 200000, .rates = .{ .input = 6, .cache_read = 0.6, .cache_write = 7.5, .output = 22.5, .cache_write_1h = 12 } },
    } },
    .{ "claude-sonnet-4-6", pricing.Price{
        .rates = .{ .input = 3, .cache_read = 0.3, .cache_write = 3.75, .output = 15, .cache_write_1h = 6 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "claude-sonnet-5", pricing.Price{
        .rates = .{ .input = 2, .cache_read = 0.2, .cache_write = 2.5, .output = 10, .cache_write_1h = 4 },
        .provider = "anthropic",
        .context = .flat,
    } },
    .{ "gemini-3.8-flash", pricing.Price{
        .rates = .{ .input = 0.75, .cache_read = 0.075, .cache_write = 0.75, .output = 3.75, .cache_write_1h = 0.75 },
        .provider = "google",
        .context = .flat,
        .next = .{ .at_epoch_ms = 1798761600000, .card = &.{
            .rates = .{ .input = 1.5, .cache_read = 0.15, .cache_write = 1.5, .output = 7.5, .cache_write_1h = 1.5 },
            .provider = "google",
            .context = .flat,
        } },
    } },
    .{ "gpt-4o", pricing.Price{
        .rates = .{ .input = 2.5, .cache_read = 1.25, .cache_write = 2.5, .output = 10, .cache_write_1h = 2.5 },
        .provider = "openai",
        .context = .flat,
    } },
    .{ "gpt-5.5", pricing.Price{
        .rates = .{ .input = 5, .cache_read = 0.5, .cache_write = 5, .output = 30, .cache_write_1h = 5 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 10, .cache_read = 1, .cache_write = 10, .output = 45, .cache_write_1h = 10 } },
    } },
    .{ "gpt-5.6-luna", pricing.Price{
        .rates = .{ .input = 0.2, .cache_read = 0.02, .cache_write = 0.25, .output = 1.2, .cache_write_1h = 0.25 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 0.4, .cache_read = 0.04, .cache_write = 0.5, .output = 1.8, .cache_write_1h = 0.5 } },
    } },
    .{ "gpt-5.6-sol", pricing.Price{
        .rates = .{ .input = 4, .cache_read = 0.4, .cache_write = 5, .output = 20, .cache_write_1h = 5 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 8, .cache_read = 0.8, .cache_write = 10, .output = 30, .cache_write_1h = 10 } },
    } },
    .{ "gpt-5.6-terra", pricing.Price{
        .rates = .{ .input = 2, .cache_read = 0.2, .cache_write = 2.5, .output = 12, .cache_write_1h = 2.5 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 4, .cache_read = 0.4, .cache_write = 5, .output = 18, .cache_write_1h = 5 } },
    } },
    .{ "gpt-6-luna", pricing.Price{
        .rates = .{ .input = 0.1, .cache_read = 0.01, .cache_write = 0.125, .output = 0.5, .cache_write_1h = 0.125 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 0.2, .cache_read = 0.02, .cache_write = 0.25, .output = 0.75, .cache_write_1h = 0.25 } },
    } },
    .{ "gpt-6-sol", pricing.Price{
        .rates = .{ .input = 2, .cache_read = 0.2, .cache_write = 2.5, .output = 10, .cache_write_1h = 2.5 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 4, .cache_read = 0.4, .cache_write = 5, .output = 15, .cache_write_1h = 5 } },
    } },
    .{ "gpt-6.1-sol", pricing.Price{
        .rates = .{ .input = 2, .cache_read = 0.2, .cache_write = 2.5, .output = 10, .cache_write_1h = 2.5 },
        .provider = "openai",
        .context = .tiered,
        .long_context = .{ .from_tokens = 272000, .rates = .{ .input = 4, .cache_read = 0.4, .cache_write = 5, .output = 15, .cache_write_1h = 5 } },
    } },
    .{ "gpt-oss-120b", pricing.Price{
        .rates = .{ .input = 0.35, .cache_read = 0.35, .cache_write = 0.35, .output = 0.75, .cache_write_1h = 0.35 },
        .provider = "cerebras",
        .context = .flat,
    } },
    .{ "gpt-oss-120b@openrouter", pricing.Price{
        .rates = .{ .input = 0.35, .cache_read = 0.35, .cache_write = 0.35, .output = 0.75, .cache_write_1h = 0.35 },
        .provider = "openrouter",
        .context = .flat,
    } },
    .{ "qwen-3.8-27b", pricing.Price{
        .rates = .{ .input = 0.99, .cache_read = 0.99, .cache_write = 0.99, .output = 1.49, .cache_write_1h = 0.99 },
        .provider = "cerebras",
        .context = .flat,
    } },
    .{ "qwen3.8-27b", pricing.Price{
        .rates = .{ .input = 0.99, .cache_read = 0.99, .cache_write = 0.99, .output = 1.49, .cache_write_1h = 0.99 },
        .provider = "vercel",
        .context = .flat,
    } },
    .{ "typesafe-ai/jev", pricing.Price{
        .rates = .{ .input = 0.042, .cache_read = 0.042, .cache_write = 0.042, .output = 0, .cache_write_1h = 0.042 },
        .provider = "vercel",
        .context = .flat,
    } },
});
