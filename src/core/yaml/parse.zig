//! Bounded syntax tree for one failsafe YAML 1.2 document.
//! The grammar is a recursive descent over lines. It refuses whatever the
//! pinned parser refuses, and the recoverable malformed inputs it tolerates.
const std = @import("std");
const text = @import("text.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || std.Io.Cancelable || error{InvalidFrontmatter};

pub const max_bytes = 64 * 1024;
pub const max_lines = 4096;
pub const max_nodes = 4096;
pub const max_depth = 32;
pub const max_anchors = 64;
pub const max_anchor_bytes = 128;
pub const max_key_bytes = 4096;
/// Implicit keys end within this many UTF-16 units of their start.
const max_implicit_key = 1024;

pub const Refusal = struct {
    summary: []const u8,
    /// Byte offset of the refused syntax. Absent once the syntax is accepted.
    offset: ?usize = null,
};

pub const Node = struct {
    value: Value = .{ .scalar = "" },
    anchored: bool = false,

    pub const Value = union(enum) {
        scalar: []const u8,
        sequence: std.ArrayList(*Node),
        mapping: Mapping,
        /// Null when no earlier node carries the anchor.
        alias: ?*Node,
    };
};

pub const Mapping = struct {
    pairs: std.ArrayList(Pair) = .empty,
    names: std.StringHashMapUnmanaged(void) = .empty,
};

pub const Pair = struct {
    key: *Node,
    /// Null when the key has no value indicator.
    value: ?*Node = null,
};

const Properties = struct {
    anchor: ?[]const u8 = null,
    tag: ?Tag = null,
    /// Offset of the first property.
    start: usize = 0,

    const Tag = struct { name: []const u8, offset: usize };

    fn none(properties: Properties) bool {
        return properties.anchor == null and properties.tag == null;
    }
};

/// Where a block node may sit relative to its parent collection.
const Slot = struct {
    /// Null for the document root.
    parent: ?usize,
    role: enum { document, item, key, value },
    /// A block collection may start on the line of the preceding indicator.
    compact: bool = true,

    fn holds(slot: Slot, parser: *const Parser) bool {
        const parent = slot.parent orelse return true;
        if (parser.indent > parent) return true;
        // A sequence may share the parent mapping's indentation.
        const mapped = slot.role == .key or slot.role == .value;
        return mapped and parser.indent == parent and !parser.tabbed and parser.indicator('-');
    }
};

pub const Parser = struct {
    arena: Allocator,
    io: std.Io,
    source: []const u8,
    refusal: ?Refusal = null,
    /// A mapping key is not a scalar. Reported after the remaining syntax.
    collection_key: bool = false,
    position: usize = 0,
    /// Columns before the current node, counting leading spaces and compact indicators.
    indent: usize = 0,
    /// A tab separates the start of the line from its content.
    tabbed: bool = false,
    ended: bool = false,
    /// The latest block node that has no content of its own.
    vacant: ?*const Node = null,
    /// Offset after the content of the latest closed line.
    tail: usize = 0,
    /// Leading spaces that a line needs to continue the current scalar or flow collection.
    minimum: usize = 0,
    lines: usize = 0,
    nodes: usize = 0,
    flow_level: usize = 0,
    anchors: std.StringHashMapUnmanaged(*Node) = .empty,
    handles: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// YAML 1.1 documents leave the host-typed tags unresolved.
    host_tags: bool = true,

    pub fn document(parser: *Parser) Error!*Node {
        try parser.admit();
        const marked = try parser.prologue();
        if (!marked) try parser.openLine();
        const root = if (parser.ended) try parser.create(0) else try parser.block(.{ .parent = null, .role = .document, .compact = !marked }, 0);
        if (!parser.ended) return parser.fail(parser.position, "Unexpected content after the document value");
        try parser.trailer();
        return root;
    }

    pub fn fail(parser: *Parser, offset: ?usize, summary: []const u8) error{InvalidFrontmatter} {
        parser.refusal = .{ .summary = summary, .offset = offset };
        return error.InvalidFrontmatter;
    }

    fn exceeded(parser: *Parser) error{InvalidFrontmatter} {
        return parser.fail(null, "Skill frontmatter exceeds the native YAML limits");
    }

    fn admit(parser: *Parser) Error!void {
        const source = parser.source;
        if (source.len > max_bytes) return parser.exceeded();
        if (!std.unicode.utf8ValidateSlice(source)) return parser.fail(null, "Skill frontmatter must be valid UTF-8");
        var lines: usize = 1;
        for (source, 0..) |byte, index| switch (byte) {
            '\n' => {
                lines += 1;
                if (lines > max_lines) return parser.exceeded();
            },
            '\r' => if (parser.at(index + 1) != '\n') return parser.fail(index, "Control characters are not allowed"),
            '\t', ' '...0x7e, 0x80...0xff => {},
            else => return parser.fail(index, "Control characters are not allowed"),
        };
    }

    fn create(parser: *Parser, depth: usize) Error!*Node {
        if (parser.nodes == max_nodes or depth >= max_depth) return parser.exceeded();
        parser.nodes += 1;
        const node = try parser.arena.create(Node);
        node.* = .{};
        return node;
    }

    // Characters and lines.

    fn at(parser: *const Parser, index: usize) ?u8 {
        return if (index < parser.source.len) parser.source[index] else null;
    }

    fn peek(parser: *const Parser) ?u8 {
        return parser.at(parser.position);
    }

    fn separates(parser: *const Parser, index: usize) bool {
        return switch (parser.at(index) orelse return true) {
            ' ', '\t', '\n', '\r' => true,
            else => false,
        };
    }

    fn indicator(parser: *const Parser, byte: u8) bool {
        return parser.peek() == byte and parser.separates(parser.position + 1);
    }

    fn flowIndicator(parser: *const Parser, byte: u8) bool {
        if (parser.peek() != byte) return false;
        return parser.separates(parser.position + 1) or text.flowIndicator(parser.source[parser.position + 1]);
    }

    fn lineEnd(parser: *const Parser) bool {
        return switch (parser.peek() orelse return true) {
            '\n', '\r', '#' => true,
            else => false,
        };
    }

    fn marker(parser: *const Parser, index: usize) bool {
        const rest = parser.source[index..];
        return (std.mem.startsWith(u8, rest, "---") or std.mem.startsWith(u8, rest, "...")) and parser.separates(index + 3);
    }

    /// Reports whether the skipped run contains a tab.
    fn blanks(parser: *Parser) bool {
        var tab = false;
        while (parser.peek()) |byte| : (parser.position += 1) switch (byte) {
            ' ' => {},
            '\t' => tab = true,
            else => break,
        };
        return tab;
    }

    fn takeBreak(parser: *Parser) Error!bool {
        const byte = parser.peek() orelse return false;
        if (byte != '\n' and byte != '\r') return false;
        parser.position += if (byte == '\r') 2 else 1;
        parser.lines += 1;
        if (parser.lines % 64 == 0) try parser.io.checkCancel();
        return true;
    }

    fn comment(parser: *Parser) Error!void {
        if (parser.peek() != '#') return;
        if (parser.position != 0 and !parser.separates(parser.position - 1))
            return parser.fail(parser.position, "Comments must be separated from other tokens by white space characters");
        parser.position = std.mem.findScalarPos(u8, parser.source, parser.position, '\n') orelse parser.source.len;
        if (parser.position != 0 and parser.at(parser.position) == '\n' and parser.source[parser.position - 1] == '\r')
            parser.position -= 1;
    }

    /// Moves from the start of a line to the next content, skipping blank and comment lines.
    fn openLine(parser: *Parser) Error!void {
        var indented_comment = false;
        while (true) {
            const start = parser.position;
            while (parser.peek() == ' ') parser.position += 1;
            parser.indent = parser.position - start;
            // The pinned lexer relaxes the minimum on such a line, even a blank or comment one.
            if (parser.minimum > parser.indent and !parser.separates(parser.position + 1)) parser.minimum = parser.indent;
            parser.tabbed = parser.blanks();
            if (!parser.lineEnd()) {
                parser.ended = parser.indent == 0 and !parser.tabbed and parser.marker(parser.position);
                return;
            }
            if (parser.peek() == '#') indented_comment = indented_comment or parser.indent != 0;
            // The pin moves such a comment out of its collection and then refuses the tab.
            if (parser.position == parser.source.len and parser.tabbed and indented_comment) return parser.tabs();
            try parser.comment();
            if (try parser.takeBreak()) continue;
            parser.ended = true;
            return;
        }
    }

    /// The pin reads a blank line as the indentation of a missing value when a tab
    /// comes no deeper than the collection at `indent`, and refuses that tab.
    fn missingValue(parser: *Parser, indent: usize) Error!void {
        const last = parser.ended and parser.position == parser.source.len;
        const next = if (last)
            std.mem.findScalarLast(u8, parser.source, '\n')
        else
            std.mem.findScalarPos(u8, parser.source, parser.tail, '\n');
        const start = (next orelse return) + 1;
        const end = std.mem.findScalarPos(u8, parser.source, start, '\n') orelse parser.source.len;
        const line = parser.source[start..end];
        const tab = std.mem.findNone(u8, line, " ") orelse return;
        if (tab <= indent and line[tab] == '\t' and std.mem.trimEnd(u8, line, " \t\r").len == 0)
            return parser.fail(start + tab, "Tabs are not allowed as indentation");
    }

    /// Requires the rest of the current line to be blank or a comment.
    fn closeLine(parser: *Parser) Error!void {
        _ = parser.blanks();
        if (!parser.lineEnd()) return parser.fail(parser.position, "Unexpected content at node end");
        try parser.comment();
        parser.tail = parser.position;
        if (try parser.takeBreak()) return parser.openLine();
        parser.ended = true;
    }

    // Document prologue and trailer.

    /// Returns whether an explicit document marker precedes the content.
    fn prologue(parser: *Parser) Error!bool {
        try parser.handles.put(parser.arena, "!!", "tag:yaml.org,2002:");
        var directives = false;
        while (true) {
            const start = parser.position;
            // The pin drops this mark. In a skill it precedes the opening fence instead.
            if (std.mem.startsWith(u8, parser.source[start..], "\u{feff}"))
                return parser.fail(start, "Unexpected byte order mark");
            if (parser.peek() == '%') {
                directives = true;
                try parser.directive();
            } else {
                _ = parser.blanks();
                if (!parser.lineEnd()) {
                    parser.position = start;
                    break;
                }
                try parser.comment();
            }
            if (!try parser.takeBreak()) break;
        }
        if (parser.peek() == '-' and parser.marker(parser.position)) {
            parser.position += 3;
            return true;
        }
        if (directives) return parser.fail(parser.position, "Missing directives-end/doc-start indicator line");
        return false;
    }

    fn directive(parser: *Parser) Error!void {
        const start = parser.position;
        const end = std.mem.findAnyPos(u8, parser.source, start, "\r\n") orelse parser.source.len;
        parser.position = end;
        var line = parser.source[start..end];
        var index: usize = 1;
        while (std.mem.findScalarPos(u8, line, index, '#')) |hash| : (index = hash + 1) {
            if (!text.blank(line[hash - 1])) continue;
            line = line[0..hash];
            break;
        }
        var parts = std.mem.tokenizeAny(u8, line, " \t");
        const name = parts.next().?;
        if (std.mem.eql(u8, name, "%TAG")) {
            const handle = parts.next();
            const prefix = parts.next();
            if (prefix == null or parts.next() != null)
                return parser.fail(start, "%TAG directive should contain exactly two parts");
            try parser.handles.put(parser.arena, handle.?, prefix.?);
        } else if (std.mem.eql(u8, name, "%YAML")) {
            const version = parts.next();
            if (version == null or parts.next() != null)
                return parser.fail(start, "%YAML directive should contain exactly one part");
            if (std.mem.eql(u8, version.?, "1.1")) {
                parser.host_tags = false;
            } else if (std.mem.eql(u8, version.?, "1.2")) {
                parser.host_tags = true;
            } else if (!decimalVersion(version.?)) {
                return parser.fail(start + 6, "Unsupported YAML version");
            }
        }
    }

    fn trailer(parser: *Parser) Error!void {
        if (parser.position == parser.source.len) return;
        const start = parser.position;
        if (parser.source[start] == '.') {
            parser.position += 3;
            try parser.closeLine();
            if (parser.position == parser.source.len) return;
        }
        return parser.fail(parser.position, "Source contains multiple documents");
    }

    // Node properties.

    fn property(parser: *Parser, properties: *Properties, flow: bool) Error!void {
        const start = parser.position;
        if (properties.none()) properties.start = start;
        parser.position += 1;
        if (parser.source[start] == '&') {
            const name = parser.anchorName();
            if (name.len == 0) return parser.fail(start, "Anchor cannot be an empty string");
            if (properties.anchor != null) return parser.fail(start, "A node can have at most one anchor");
            properties.anchor = name;
        } else {
            const source = parser.tagSource(start);
            if (properties.tag != null) return parser.fail(start, "A node can have at most one tag");
            properties.tag = .{ .name = try parser.resolveTag(source, start), .offset = start };
        }
        if (parser.separates(parser.position)) return;
        const next = parser.source[parser.position];
        if (!flow or (next != ',' and next != ']' and next != '}'))
            return parser.fail(parser.position, "Tags and anchors must be separated from the next token by white space");
    }

    fn anchorName(parser: *Parser) []const u8 {
        const start = parser.position;
        while (parser.peek()) |byte| : (parser.position += 1) if (!text.anchorByte(byte)) break;
        return parser.source[start..parser.position];
    }

    fn tagSource(parser: *Parser, start: usize) []const u8 {
        if (parser.peek() == '<') {
            while (!parser.separates(parser.position)) {
                parser.position += 1;
                if (parser.source[parser.position - 1] == '>') break;
            }
        } else while (parser.peek()) |byte| {
            if (text.tagByte(byte)) {
                parser.position += 1;
            } else if (byte == '%' and parser.hexAt(1) and parser.hexAt(2)) {
                parser.position += 3;
            } else break;
        }
        return parser.source[start..parser.position];
    }

    fn hexAt(parser: *const Parser, offset: usize) bool {
        return std.ascii.isHex(parser.at(parser.position + offset) orelse return false);
    }

    /// Returns an empty name for a tag that selects no schema type.
    fn resolveTag(parser: *Parser, source: []const u8, start: usize) Error![]const u8 {
        if (source.len == 1) return "";
        if (source[1] == '<') {
            if (source[source.len - 1] != '>') return parser.fail(start, "Verbatim tags must end with a >");
            const name = source[2 .. source.len - 1];
            if (std.mem.eql(u8, name, "!") or std.mem.eql(u8, name, "!!"))
                return parser.fail(start, "Verbatim tags aren't resolved");
            return name;
        }
        const split = std.mem.findScalarLast(u8, source, '!').? + 1;
        if (split == source.len) return parser.fail(start, "The tag has no suffix");
        const prefix = parser.handles.get(source[0..split]) orelse {
            if (split == 1) return source;
            return parser.fail(start, "Could not resolve tag");
        };
        const suffix = try parser.arena.dupe(u8, source[split..]);
        const decoded = std.Uri.percentDecodeInPlace(suffix);
        if (!std.unicode.utf8ValidateSlice(decoded)) return parser.fail(start, "Could not resolve tag");
        return std.mem.concat(parser.arena, u8, &.{ prefix, decoded });
    }

    fn merge(parser: *Parser, outer: Properties, inner: Properties) Error!Properties {
        if (outer.none()) return inner;
        if (inner.none()) return outer;
        if (outer.anchor != null and inner.anchor != null)
            return parser.fail(inner.start, "A node can have at most one anchor");
        if (outer.tag != null and inner.tag != null)
            return parser.fail(inner.start, "A node can have at most one tag");
        return .{ .anchor = outer.anchor orelse inner.anchor, .tag = outer.tag orelse inner.tag, .start = outer.start };
    }

    /// Registers the node before its children, so an alias can find its own ancestor.
    fn attach(parser: *Parser, node: *Node, properties: Properties) Error!void {
        if (node.value == .alias and !properties.none())
            return parser.fail(properties.start, "An alias node must not specify any properties");
        if (properties.tag) |tag| if (parser.host_tags) {
            const prefix = "tag:yaml.org,2002:";
            const names: []const []const u8 = switch (node.value) {
                .scalar => &.{ "binary", "merge", "timestamp" },
                .sequence => &.{ "omap", "pairs" },
                .mapping => &.{"set"},
                .alias => &.{},
            };
            if (std.mem.startsWith(u8, tag.name, prefix)) for (names) |name| {
                if (std.mem.eql(u8, tag.name[prefix.len..], name))
                    return parser.fail(tag.offset, "The tag has no native JSON value");
            };
        };
        const name = properties.anchor orelse return;
        if (name.len > max_anchor_bytes or parser.anchors.count() == max_anchors and !parser.anchors.contains(name))
            return parser.exceeded();
        node.anchored = true;
        try parser.anchors.put(parser.arena, name, node);
    }

    // Block nodes. Each returns with the parser at the next content line or the end.

    fn block(parser: *Parser, slot: Slot, depth: usize) Error!*Node {
        const node = try parser.create(depth);
        var outer: Properties = .{};
        var inner: Properties = .{};
        var fresh = slot.compact;
        // The pin treats the text after `-` and `?` as the start of a line.
        var line_head = slot.role != .value;
        const start = parser.position;
        var tab = parser.blanks() or (slot.parent == null and parser.tabbed);
        if (slot.compact) parser.indent += parser.position - start;
        var lead_tab = tab;
        while (true) {
            if (parser.lineEnd()) {
                outer = try parser.merge(outer, inner);
                inner = .{};
                try parser.closeLine();
                if (parser.ended or !slot.holds(parser)) {
                    parser.vacant = node;
                    try parser.attach(node, outer);
                    return node;
                }
                fresh = true;
                line_head = true;
                tab = parser.tabbed;
            }
            if (inner.none()) lead_tab = tab;
            const byte = parser.peek().?;
            if (byte != '&' and byte != '!') break;
            if (tab and line_head) return parser.tabs();
            try parser.property(&inner, false);
            tab = parser.blanks();
            line_head = false;
        }

        const content = parser.position;
        const opening = parser.source[content];
        if (parser.indicator('-')) {
            if (!fresh) return parser.fail(content, "Unexpected block-seq-ind on same line with key");
            if (!inner.none()) return parser.fail(inner.start, "Missing newline after block sequence props");
            if (lead_tab) return parser.tabs();
            node.value = .{ .sequence = .empty };
            try parser.attach(node, outer);
            try parser.sequence(node, depth);
            return node;
        }
        if (parser.indicator('?') or parser.indicator(':')) {
            if (!fresh) return parser.fail(content, "Nested mappings are not allowed in compact mappings");
            if (opening == '?' and !inner.none())
                return parser.fail(content, "Anchors and tags must be after the ? indicator");
            if (lead_tab or tab and slot.role == .value) return parser.tabs();
            node.value = .{ .mapping = .{} };
            // Properties before an empty first key belong to a mapping that is itself a value.
            const keyed = opening == ':' and slot.role != .value;
            try parser.attach(node, if (keyed) outer else try parser.merge(outer, inner));
            if (opening == '?') {
                try parser.mapping(node, null, depth);
            } else {
                const key = try parser.create(depth + 1);
                if (keyed) try parser.attach(key, inner);
                try parser.mapping(node, .{ .node = key, .offset = content }, depth);
            }
            return node;
        }
        if (opening == '|' or opening == '>') {
            node.value = .{ .scalar = try parser.blockScalar(slot) };
            try parser.attach(node, try parser.merge(outer, inner));
            return node;
        }

        // A collection registers its properties first. As a key it is refused anyway.
        const flow = opening == '[' or opening == '{';
        const multiline = if (flow)
            try parser.flowCollection(node, try parser.merge(outer, inner), depth)
        else
            try parser.scalarOrAlias(node, false);
        const end = parser.position;
        _ = parser.blanks();
        if (parser.indicator(':')) {
            const key_start = if (inner.none()) content else inner.start;
            if (!fresh) return parser.fail(content, "Nested mappings are not allowed in compact mappings");
            if (lead_tab) return parser.tabs();
            try parser.implicitKey(content, key_start, multiline);
            const parent = try parser.create(depth);
            parent.value = .{ .mapping = .{} };
            if (!flow) {
                try parser.attach(parent, outer);
                try parser.attach(node, inner);
            }
            try parser.mapping(parent, .{ .node = node, .offset = content }, depth);
            return parent;
        }
        parser.position = end;
        if (!flow) try parser.attach(node, try parser.merge(outer, inner));
        try parser.closeLine();
        return node;
    }

    /// Points at the first tab of the current line.
    fn tabs(parser: *Parser) error{InvalidFrontmatter} {
        const before = parser.source[0..parser.position];
        const line = if (std.mem.findScalarLast(u8, before, '\n')) |edge| edge + 1 else 0;
        const tab = std.mem.findScalarPos(u8, before, line, '\t') orelse before.len;
        return parser.fail(tab, "Tabs are not allowed as indentation");
    }

    fn implicitKey(parser: *Parser, content: usize, start: usize, multiline: bool) Error!void {
        if (multiline) return parser.fail(content, "Implicit keys need to be on a single line");
        if (text.utf16Length(parser.source[start..parser.position]) > max_implicit_key)
            return parser.fail(content, "The : indicator must be at most 1024 chars after the start of an implicit block mapping key");
    }

    /// Consumes the indicator of a block collection at `indent`.
    fn enter(parser: *Parser, indent: usize) void {
        parser.position += 1;
        parser.indent = indent + 1;
        parser.minimum = indent + 1;
    }

    fn sequence(parser: *Parser, node: *Node, depth: usize) Error!void {
        const indent = parser.indent;
        while (true) {
            parser.enter(indent);
            const item = try parser.block(.{ .parent = indent, .role = .item }, depth + 1);
            try node.value.sequence.append(parser.arena, item);
            if (parser.ended and item == parser.vacant) try parser.missingValue(indent);
            if (parser.ended or parser.indent < indent) return;
            if (parser.indent > indent)
                return parser.fail(parser.position, "All sequence items must start at the same column");
            if (parser.tabbed or !parser.indicator('-')) return;
        }
    }

    const Key = struct { node: *Node, offset: usize };

    /// `first` is an implicit key whose colon is next, or null at an explicit key.
    fn mapping(parser: *Parser, node: *Node, first: ?Key, depth: usize) Error!void {
        const indent = parser.indent;
        var implicit = first;
        while (true) {
            var pair: Pair = undefined;
            if (implicit) |key| {
                try parser.unique(node, key);
                parser.enter(indent);
                pair = .{ .key = key.node, .value = try parser.block(.{ .parent = indent, .role = .value, .compact = false }, depth + 1) };
            } else {
                parser.enter(indent);
                const offset = std.mem.findNonePos(u8, parser.source, parser.position, " \t") orelse parser.position;
                pair = .{ .key = try parser.block(.{ .parent = indent, .role = .key }, depth + 1) };
                try parser.unique(node, .{ .node = pair.key, .offset = offset });
                if (!parser.ended and parser.indent == indent and !parser.tabbed and parser.indicator(':')) {
                    parser.enter(indent);
                    pair.value = try parser.block(.{ .parent = indent, .role = .value }, depth + 1);
                    // The pin nests this empty key under the value that is missing here.
                    if (parser.vacant == pair.value and !parser.ended and parser.indent == indent and parser.indicator(':'))
                        return parser.fail(parser.position, "An empty key must not follow an empty explicit value");
                }
            }
            try node.value.mapping.pairs.append(parser.arena, pair);
            const missing = if (pair.value) |value| value == parser.vacant else parser.ended or pair.key != parser.vacant;
            if (missing and (parser.ended or parser.indent == indent)) try parser.missingValue(indent);
            if (parser.ended or parser.indent < indent) return;
            if (parser.indent > indent)
                return parser.fail(parser.position, "All mapping items must start at the same column");
            implicit = try parser.entry(depth + 1);
        }
    }

    /// Reads up to the colon of the next implicit key, or null at an explicit key.
    fn entry(parser: *Parser, depth: usize) Error!?Key {
        if (parser.tabbed) return parser.tabs();
        const start = parser.position;
        var properties: Properties = .{};
        while (parser.peek() == '&' or parser.peek() == '!') {
            try parser.property(&properties, false);
            _ = parser.blanks();
        }
        const content = parser.position;
        if (parser.indicator('?')) {
            if (!properties.none()) return parser.fail(content, "Anchors and tags must be after the ? indicator");
            return null;
        }
        if (parser.indicator('-'))
            return parser.fail(content, "A block sequence may not be used as an implicit map key");
        const key = try parser.create(depth);
        if (parser.lineEnd()) return parser.fail(start, "Implicit map keys need to be followed by map values");
        if (!parser.indicator(':')) {
            const opening = parser.source[content];
            if (opening == '|' or opening == '>')
                return parser.fail(content, "Implicit keys need to be on a single line");
            const multiline = if (opening == '[' or opening == '{')
                try parser.flowCollection(key, properties, depth)
            else
                try parser.scalarOrAlias(key, false);
            _ = parser.blanks();
            if (!parser.indicator(':')) return parser.fail(content, "Implicit map keys need to be followed by map values");
            try parser.implicitKey(content, start, multiline);
            if (key.value == .sequence or key.value == .mapping) return .{ .node = key, .offset = content };
        }
        try parser.attach(key, properties);
        return .{ .node = key, .offset = content };
    }

    fn unique(parser: *Parser, node: *Node, key: Key) Error!void {
        if (key.node.value != .scalar) {
            parser.collection_key = true;
            return;
        }
        const name = key.node.value.scalar;
        if (name.len > max_key_bytes) return parser.exceeded();
        const slot = try node.value.mapping.names.getOrPut(parser.arena, name);
        if (slot.found_existing) return parser.fail(key.offset, "Map keys must be unique");
    }

    // Scalars.

    /// Returns the offset past the leading spaces of a line that continues the
    /// current scalar. A blank line always continues it.
    fn continues(parser: *const Parser, start: usize) ?usize {
        if (parser.minimum == 0) return if (parser.marker(start)) null else start;
        var index = start;
        while (parser.at(index) == ' ') index += 1;
        const blank_line = parser.at(index) == '\n' or parser.at(index) == '\r';
        return if (blank_line or index - start >= parser.minimum) index else null;
    }

    fn breakLength(parser: *const Parser, index: usize) usize {
        return if (parser.source[index] == '\r') 2 else 1;
    }

    /// Returns whether the token spans lines.
    fn scalarOrAlias(parser: *Parser, node: *Node, flow: bool) Error!bool {
        const start = parser.position;
        switch (parser.source[start]) {
            '*' => {
                parser.position += 1;
                const name = parser.anchorName();
                if (name.len == 0) return parser.fail(start, "Alias cannot be an empty string");
                node.value = .{ .alias = parser.anchors.get(name) };
            },
            '\'', '"' => node.value = .{ .scalar = try parser.quoted() },
            else => node.value = .{ .scalar = try parser.plain(flow) },
        }
        return std.mem.findScalar(u8, parser.source[start..parser.position], '\n') != null;
    }

    fn plain(parser: *Parser, flow: bool) Error![]const u8 {
        const start = parser.position;
        const summary = switch (parser.source[start]) {
            ',' => "Plain value cannot start with flow indicator character ,",
            '%' => "Plain value cannot start with directive indicator character %",
            '|', '>' => "Plain value cannot start with block scalar indicator",
            '@', '`' => "Plain value cannot start with reserved character",
            ']', '}' => "Unexpected flow collection end",
            else => "",
        };
        if (summary.len != 0) return parser.fail(start, summary);
        var index = start;
        var end = start;
        while (parser.at(index)) |byte| switch (byte) {
            ' ', '\t' => {
                index += 1;
                if (parser.at(index) == '#') break;
            },
            '\n', '\r' => {
                const next = index + parser.breakLength(index);
                index = parser.continues(next) orelse break;
                if (parser.at(index) == '#') break;
            },
            else => {
                if (flow and text.flowIndicator(byte)) break;
                index += 1;
                if (byte == ':' and (parser.separates(index) or flow and text.flowIndicator(parser.source[index]))) break;
                end = index;
            },
        };
        parser.position = end;
        return (try text.fold(parser.arena, parser.source[start..end])) orelse
            parser.fail(start, "Folded scalars must not contain Unicode line separators");
    }

    fn quoted(parser: *Parser) Error![]const u8 {
        const start = parser.position;
        const quote = parser.source[start];
        const missing = if (quote == '"') "Missing closing \"quote" else "Missing closing 'quote";
        var index = start + 1;
        while (true) {
            const byte = parser.at(index) orelse return parser.fail(index, missing);
            if (byte == '\n' or byte == '\r') {
                index = parser.continues(index + parser.breakLength(index)) orelse return parser.fail(index, missing);
                continue;
            }
            index += 1;
            if (byte == '\\' and quote == '"') {
                if (parser.at(index) == '"' or parser.at(index) == '\\') index += 1;
            } else if (byte == quote) {
                if (quote == '"' or parser.at(index) != '\'') break;
                index += 1;
            }
        }
        const raw = parser.source[start + 1 .. index - 1];
        if (quote == '"') switch (try text.double(parser.arena, raw)) {
            .text => |value| {
                parser.position = index;
                return value;
            },
            .invalid => |offset| return parser.fail(start + 1 + offset, "Invalid escape sequence"),
        };
        const value = (try text.single(parser.arena, raw)) orelse
            return parser.fail(start, "Folded scalars must not contain Unicode line separators");
        parser.position = index;
        return value;
    }

    /// Leaves the parser at the content line after the scalar.
    fn blockScalar(parser: *Parser, slot: Slot) Error![]const u8 {
        const start = parser.position;
        while (!parser.separates(parser.position) and parser.peek() != '#') parser.position += 1;
        const header = text.Header.parse(parser.source[start..parser.position]) orelse
            return parser.fail(start, "Block scalar header includes extra characters");
        _ = parser.blanks();
        if (!parser.lineEnd()) return parser.fail(parser.position, "Unexpected token in block scalar header");
        try parser.comment();

        var base: ?usize = if (header.indent) |amount| amount + (slot.parent orelse 0) else null;
        // Lines at `floor` belong to the scalar. A relaxed minimum can put it below `base`.
        var floor = if (header.indent) |amount| amount - 1 + @max(parser.minimum, 1) else parser.minimum;
        var widest: usize = 0;
        var lines: std.ArrayList(text.Line) = .empty;
        var open = try parser.takeBreak();
        while (open) {
            const line = parser.position;
            while (parser.peek() == ' ') parser.position += 1;
            const indent = parser.position - line;
            const byte = parser.peek() orelse {
                // Unterminated trailing spaces belong to the scalar only at its own indentation.
                const kept = if (indent >= floor) indent else 0;
                if (lines.items.len != 0 or kept != 0) try lines.append(parser.arena, .{ .indent = kept, .content = "" });
                break;
            };
            if (byte == '\n' or byte == '\r') {
                widest = @max(widest, indent);
                try lines.append(parser.arena, .{ .indent = indent, .content = "" });
                open = try parser.takeBreak();
                continue;
            }
            if (indent < floor) {
                if (byte == '\t')
                    return parser.fail(parser.position, "Block scalar lines must not be less indented than their first line");
                parser.position = line;
                if (lines.items.len != 0) try lines.append(parser.arena, .{ .indent = 0, .content = "" });
                break;
            }
            if (base) |explicit| {
                if (indent < explicit)
                    return parser.fail(parser.position, "Block scalar lines must not be less indented than their first line");
            } else {
                if (widest > indent) return parser.fail(
                    parser.position,
                    "Block scalars with more-indented leading empty lines must use an explicit indentation indicator",
                );
                if (indent == 0 and slot.parent != null)
                    return parser.fail(parser.position, "Block scalar values in collections must be indented");
                base = indent;
                floor = indent;
            }
            const content = parser.position;
            parser.position = std.mem.findAnyPos(u8, parser.source, content, "\r\n") orelse parser.source.len;
            try lines.append(parser.arena, .{ .indent = indent, .content = parser.source[content..parser.position] });
            open = try parser.takeBreak();
        }
        parser.tail = parser.position;
        if (parser.position == parser.source.len) parser.ended = true else try parser.openLine();
        return text.block(parser.arena, header, lines.items, base orelse 0);
    }

    // Flow collections.

    /// Skips separation inside a flow collection and reports whether it crossed a line.
    fn gap(parser: *Parser) Error!bool {
        var crossed = false;
        while (true) {
            _ = parser.blanks();
            if (parser.peek() == '#') {
                try parser.comment();
                continue;
            }
            if (!try parser.takeBreak()) return crossed;
            crossed = true;
            const start = parser.position;
            while (parser.peek() == ' ') parser.position += 1;
            const indent = parser.position - start;
            _ = parser.blanks();
            if (parser.lineEnd()) continue;
            const byte = parser.source[parser.position];
            const closes = indent + 1 == parser.minimum and parser.flow_level == 1 and (byte == ']' or byte == '}');
            if ((indent < parser.minimum and !closes) or (indent == 0 and parser.marker(parser.position)))
                return parser.fail(parser.position, "Flow collection in block collection must be sufficiently indented");
        }
    }

    /// Returns whether the collection spans lines.
    fn flowCollection(parser: *Parser, node: *Node, properties: Properties, depth: usize) Error!bool {
        const start = parser.position;
        const map = parser.source[start] == '{';
        const close: u8 = if (map) '}' else ']';
        node.value = if (map) .{ .mapping = .{} } else .{ .sequence = .empty };
        try parser.attach(node, properties);
        parser.position += 1;
        parser.flow_level += 1;
        var separated = true;
        while (true) {
            _ = try parser.gap();
            const byte = parser.peek() orelse
                return parser.fail(parser.position, if (map) "Flow map must end with a }" else "Flow sequence must end with a ]");
            if (byte == close) break;
            if (byte == ',') {
                if (separated) return parser.fail(parser.position, "Unexpected , in flow collection");
                separated = true;
                parser.position += 1;
                continue;
            }
            if (byte == ']' or byte == '}') return parser.fail(parser.position, "Unexpected flow collection end");
            if (!separated) return parser.fail(parser.position, "Missing , between flow collection items");
            separated = false;
            try parser.flowItem(node, depth + 1);
        }
        parser.position += 1;
        parser.flow_level -= 1;
        return std.mem.findScalar(u8, parser.source[start..parser.position], '\n') != null;
    }

    fn flowItem(parser: *Parser, node: *Node, depth: usize) Error!void {
        const map = node.value == .mapping;
        var properties: Properties = .{};
        var explicit = false;
        while (true) {
            if (parser.flowIndicator('?')) {
                if (explicit) return parser.fail(parser.position, "Unexpected ? in flow collection");
                if (!properties.none()) return parser.fail(parser.position, "Anchors and tags must be after the ? indicator");
                explicit = true;
                parser.position += 1;
            } else if (parser.peek() == '&' or parser.peek() == '!') {
                try parser.property(&properties, true);
            } else break;
            if (try parser.gap() and parser.peek() == ',')
                return parser.fail(parser.position, "Unexpected , in flow collection");
        }
        const start = parser.position;
        const key_start = if (properties.none()) start else properties.start;
        const key = try parser.create(depth);
        const token = try parser.flowNode(key, properties, depth, .key);
        const crossed = try parser.gap();
        const colon = parser.flowIndicator(':') or (token.delimited and parser.peek() == ':');
        var pair: Pair = .{ .key = key };
        if (colon) {
            if (!map and !explicit) {
                if (token.multiline or crossed)
                    return parser.fail(start, "Implicit keys of flow sequence pairs need to be on a single line");
                if (text.utf16Length(parser.source[key_start..parser.position]) > max_implicit_key)
                    return parser.fail(parser.position, "The : indicator must be at most 1024 chars after the start of an implicit flow sequence key");
            }
            parser.position += 1;
            _ = try parser.gap();
            var value_properties: Properties = .{};
            while (parser.peek() == '&' or parser.peek() == '!') {
                try parser.property(&value_properties, true);
                _ = try parser.gap();
            }
            const value = try parser.create(depth);
            const value_start = parser.position;
            _ = try parser.flowNode(value, value_properties, depth, .value);
            pair.value = value;
            if (parser.position != value_start) try parser.pairComment();
        }
        if (map) {
            try parser.unique(node, .{ .node = key, .offset = start });
            return node.value.mapping.pairs.append(parser.arena, pair);
        }
        const item = if (colon or explicit) single: {
            const wrapper = try parser.create(depth);
            wrapper.value = .{ .mapping = .{} };
            try parser.unique(wrapper, .{ .node = key, .offset = start });
            try wrapper.value.mapping.pairs.append(parser.arena, pair);
            break :single wrapper;
        } else key;
        try node.value.sequence.append(parser.arena, item);
    }

    /// The pin loses the break between a pair and a comment that starts the next line.
    fn pairComment(parser: *Parser) Error!void {
        const end = std.mem.findScalarPos(u8, parser.source, parser.position, '\n') orelse return;
        const rest = std.mem.trim(u8, parser.source[parser.position..end], " \t\r");
        if (parser.at(end + 1) == '#' and (rest.len == 0 or rest[0] == '#'))
            return parser.fail(end + 1, "Comments must be separated from other tokens by white space characters");
    }

    const Token = struct {
        multiline: bool = false,
        /// A quoted or bracketed key may touch its colon.
        delimited: bool = false,
    };

    /// Reads one flow node, or leaves an empty scalar before a separator.
    fn flowNode(parser: *Parser, node: *Node, properties: Properties, depth: usize, role: enum { key, value }) Error!Token {
        const position = parser.position;
        const byte = parser.peek() orelse 0;
        if (role == .value) {
            if (parser.flowIndicator(':')) return parser.fail(position, "Unexpected : in flow collection");
            if (parser.flowIndicator('?')) return parser.fail(position, "Missing , between flow collection items");
        }
        if (parser.flowIndicator('-'))
            return parser.fail(position, "Block collections are not allowed within flow collections");
        if (byte == '[' or byte == '{')
            return .{ .multiline = try parser.flowCollection(node, properties, depth), .delimited = true };
        var token: Token = .{};
        if (byte != 0 and byte != ',' and byte != ']' and byte != '}' and !parser.flowIndicator(':')) token = .{
            .multiline = try parser.scalarOrAlias(node, true),
            .delimited = byte == '"' or byte == '\'',
        };
        try parser.attach(node, properties);
        return token;
    }
};

fn decimalVersion(source: []const u8) bool {
    const dot = std.mem.findScalar(u8, source, '.') orelse return false;
    return allDigits(source[0..dot]) and allDigits(source[dot + 1 ..]);
}

fn allDigits(source: []const u8) bool {
    for (source) |byte| if (!std.ascii.isDigit(byte)) return false;
    return source.len != 0;
}
