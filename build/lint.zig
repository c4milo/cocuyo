//! `zig build lint`: the cognitive-complexity score, then the tools/lint rules over the tree, then
//! the same rules over a canary tree. build.zig stays short (CLAUDE.md, Layout), so the wiring is
//! in this file.
//!
//! The rules run with no `--rule` argument, so every rule tools/lint/main.zig registers checks the
//! build. A clean tree cannot show that: a run that dropped a rule passes a tree that rule would
//! have passed anyway. The canary tree shows it. It is a tree written into the build cache holding
//! one violation of every rule, and the lint must exit 1 over it and print each rule of
//! `canary_rules` on stdout. Both runs take their arguments from `add_rules_run`, so a change to
//! how the rules are selected applies to the canary too.
const std = @import("std");

/// The cognitive-complexity threshold of CLAUDE.md (Conventions). Never raised: a function over it
/// is split.
const cognitive_complexity_max = "15";

/// Every rule the canary must see reported: every rule tools/lint/main.zig registers.
const canary_rules = [_][]const u8{
    "heap",
    "io",
    "determinism",
    "unbounded-loop",
    "relative-import",
    "markdown",
    "file-length",
    "magic-numbers",
    "defer-order",
    "unreleased-acquire",
    "global-state",
    "typed-constants",
    "standard-terms",
};

/// The findings the canary must see beside each rule's name, where one rule checks more than one
/// thing. The typed-constants rule reports three things (docs/design.md §16 decision 56):
///
/// - a limit in a constants file;
/// - a limit in any other file that is no limits file;
/// - a constant of a limits file with no limit's name.
const canary_messages = [_][]const u8{
    "const canary_bytes_max is a limit",
    "const canary_slots_max is a limit",
    "const canary_chunk_bytes is in a limits file",
};

/// The most lines a hand-written file may hold (tools/lint/file_length.zig).
const file_length_lines_max = 500;

/// One violation of each Zig rule under `src/`, a limit outside a limits file among them, then
/// enough comment lines to pass the file-length limit.
const canary_source =
    \\const std = @import("std");
    \\const other = @import("/canary/other.zig");
    \\const canary_slots_max: usize = 4;
    \\var shared: u32 = 0;
    \\threadlocal var silence_ns: u64 = 0;
    \\pub fn canary(allocator: std.mem.Allocator) !void {
    \\    _ = allocator;
    \\    _ = std.posix;
    \\    _ = std.time;
    \\    while (true) {}
    \\    var buffer: [4096]u8 = undefined;
    \\    _ = &buffer;
    \\    if (buffer.len == 0) return error.Empty;
    \\}
    \\pub fn parse(reader: *Reader, buffer: []u8) !void {
    \\    _ = buffer[0..try reader.read_int(u16)];
    \\}
    \\pub fn ordering(path: []const u8) !void {
    \\    const socket = try open(path);
    \\    try bind(socket);
    \\    defer release_everything();
    \\}
    \\pub fn taking(family: u8) !void {
    \\    const taken = try open_datagram(family);
    \\    try arm(taken);
    \\}
    \\
++ "//\n" ** file_length_lines_max;

/// A constants file with an integer constant that has no type and a limit, each of which the
/// typed-constants rule refuses. The magic-numbers rule reads no file of this name.
const canary_constants =
    \\pub const canary_bytes = 4;
    \\pub const canary_bytes_max: usize = 4;
    \\
;

/// A limits file with a constant whose name has no limit's suffix, which the typed-constants rule
/// refuses.
const canary_limits =
    \\pub const canary_chunk_bytes: usize = 4;
    \\
;

/// A fence with no language, which the markdown rule refuses.
const canary_markdown =
    \\# canary
    \\
    \\```
    \\code
    \\```
    \\
;

pub const Options = struct {
    /// Every directory the complexity score reads, beside build.zig itself.
    source_directories: []const []const u8,
    /// Every directory the tools/lint rules read.
    rule_directories: []const []const u8,
    /// Files outside those directories the rules read all the same.
    rule_files: []const []const u8,
    /// Path prefixes neither reads, on purpose.
    exempt: []const []const u8,
    /// The check that every tracked file a rule or the score reads is read (c4milo/cocuyo#12).
    coverage: *std.Build.Step.Compile,
    /// The complexity tool, built on pepegrillo.
    complexity: *std.Build.Step.Compile,
    /// The tools/lint driver, built on pepegrillo.
    rules: *std.Build.Step.Compile,
};

pub fn add(b: *std.Build, options: Options) *std.Build.Step {
    const complexity_run = b.addRunArtifact(options.complexity);
    complexity_run.addArgs(&.{ "--max", cognitive_complexity_max });
    complexity_run.addFileArg(b.path("build.zig"));
    for (options.source_directories) |directory| {
        complexity_run.addDirectoryArg(b.path(directory));
    }

    const tree_run = b.addRunArtifact(options.rules);
    for (options.rule_directories) |directory| tree_run.addDirectoryArg(b.path(directory));
    for (options.rule_files) |file| tree_run.addFileArg(b.path(file));
    tree_run.step.dependOn(&complexity_run.step);

    const canary_run = b.addRunArtifact(options.rules);
    canary_run.addDirectoryArg(add_canary_tree(b));
    canary_run.expectExitCode(1);
    for (canary_rules) |rule| {
        canary_run.addCheck(.{ .expect_stdout_match = b.fmt("[{s}]", .{rule}) });
    }
    for (canary_messages) |message| canary_run.addCheck(.{ .expect_stdout_match = message });
    canary_run.step.dependOn(&tree_run.step);

    // Neither the score nor the rules can see a directory they were never handed, so the tracked
    // files are read against both lists, in the build root, where `git ls-files` names them.
    const coverage_run = b.addRunArtifact(options.coverage);
    coverage_run.setCwd(b.path("."));
    coverage_run.addArg("--rules");
    coverage_run.addArgs(options.rule_directories);
    coverage_run.addArg("--rule-files");
    coverage_run.addArgs(options.rule_files);
    coverage_run.addArg("--score");
    coverage_run.addArgs(options.source_directories);
    coverage_run.addArgs(&.{ "--score-files", "build.zig", "--exempt" });
    coverage_run.addArgs(options.exempt);
    coverage_run.step.dependOn(&canary_run.step);

    const lint_step = b.step("lint", "Score cognitive complexity, run the tools/lint rules, and check they read every file");
    lint_step.dependOn(&coverage_run.step);
    return lint_step;
}

fn add_canary_tree(b: *std.Build) std.Build.LazyPath {
    const tree = b.addWriteFiles();
    _ = tree.add("src/resolver/canary.zig", canary_source);
    _ = tree.add("src/resolver/constants.zig", canary_constants);
    _ = tree.add("src/resolver/limits.zig", canary_limits);
    _ = tree.add("docs/canary.md", canary_markdown);
    return tree.getDirectory();
}
