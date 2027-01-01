//! Build graph for cocuyo (docs/design.md §15 step 0): `zig build` compiles every module,
//! `zig build lint` scores every function's cognitive complexity and runs the rules of tools/lint
//! over the tree, `zig build test` runs the lint, the graph check and every module's unit tests,
//! and `zig build test-<module>` runs one module's tests with nothing else in the graph, which is
//! what a mutation is measured against.
//!
//! `zig build graph-check` is step 0's own check: it compiles a source that imports `config` from
//! inside a module of the `resolver` shape and requires the compile to fail, so §2's claim that
//! the state machine cannot reach the config parser is checked rather than asserted.
//!
//! `zig build lint-commits` checks the commit messages this branch adds and `zig build hooks`
//! points this clone's core.hooksPath at .githooks; neither is part of `zig build test`, because
//! commit shape is a property of the history, not of the code.
//!
//! The library has no dependencies and is meant to keep it that way (CLAUDE.md, Ask before). The
//! tools take one: pepegrillo, a lazy package in build.zig.zon that only the root build requests,
//! so a project depending on cocuyo never fetches it. The module graph is build/modules.zig.
const std = @import("std");
const assert = std.debug.assert;
const modules = @import("build/modules.zig");
const lint = @import("build/lint.zig");
const graph_check = @import("build/graph_check.zig");
const consumer_check = @import("build/consumer_check.zig");
const readme_check = @import("build/readme_check.zig");
const every_field = @import("build/every_field.zig");
const examples = @import("build/examples.zig");
const conformance = @import("build/conformance.zig");
const bench = @import("build/bench.zig");
const spec = @import("build/spec.zig");
const dot = @import("build/dot.zig");
const quic = @import("build/quic.zig");
const doq = @import("build/doq.zig");
const doh = @import("build/doh.zig");
const dnssec_verifier = @import("build/dnssec.zig");
const dnslib = @import("build/dnslib.zig");
const fuzz = @import("build/fuzz.zig");
const orders = @import("build/orders.zig");
const coverage = @import("build/coverage.zig");
const guide = @import("build/guide.zig");
const fill_check = @import("build/fill_check.zig");
const instructions = @import("build/instructions.zig");

/// Every directory `zig build lint` scores and `zig build fmt` checks, beside build.zig itself.
const source_directories = [_][]const u8{ "build", "src", "tools", "examples", "bench", "io" };

/// Every directory the tools/lint rules read: the sources above, the documents, which the
/// markdown rule covers, and the models, whose length the file-length rule bounds.
const lint_rule_directories = [_][]const u8{ "build", "src", "tools", "examples", "bench", "io", "docs", "spec" };

/// Files outside those directories that the rules read all the same: the Markdown, because each
/// renders on GitHub as written (CLAUDE.md, Conventions), and this file.
const lint_rule_files = [_][]const u8{ "README.md", "CLAUDE.md", "REVIEW.md", "CONTRIBUTING.md", "SECURITY.md", "build.zig" };

/// What neither the rules nor the score read, on purpose: `test/` holds fixtures that are whole
/// packages of their own, outside every linted directory because a nested build leaves packages
/// beside them (CLAUDE.md, Layout). `tools/lint_coverage.zig` requires every other tracked file a
/// check reads to be read (c4milo/cocuyo#12).
const lint_exempt = [_][]const u8{"test/"};

/// Every tool whose own tests `zig build test` runs. A build that does not run the checkers' own
/// tests lets a rule lose its test without the build reporting it. The search-order recorder and
/// the interop check's zone are here for the same reason; the recorder's two probes link a C
/// library the gate does not require.
const tool_test_roots = [_][]const u8{
    "tools/lint/main.zig",
    "tools/cognitive_complexity.zig",
    "tools/commit_lint.zig",
    "tools/graph_check.zig",
    "tools/consumer_check.zig",
    "tools/readme_check.zig",
    "tools/coverage.zig",
    "tools/search_order/recorder.zig",
    "tools/interop/zone.zig",
    "tools/tla.zig",
    "tools/mutations.zig",
    "tools/lint_coverage.zig",
    "tools/fill_check/fill_check.zig",
};

/// The git revision range `zig build lint-commits` checks.
const commit_lint_range = "origin/main..HEAD";

/// The directory `zig build hooks` points this clone's core.hooksPath at.
const hooks_directory = ".githooks";

/// The pre-push hook: a copy of pepegrillo's, which `zig build test` compares byte for byte.
const pre_push_hook = hooks_directory ++ "/pre-push";

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Assertions stay on in production (CLAUDE.md non-negotiable 3), so the build offers Debug and
    // ReleaseSafe only: `-Drelease` selects ReleaseSafe, and the `-Doptimize` option that would
    // admit ReleaseFast or ReleaseSmall is never declared.
    const release = b.option(bool, "release", "Build ReleaseSafe rather than Debug") orelse false;
    const optimize: std.builtin.OptimizeMode = if (release) .ReleaseSafe else .Debug;
    assert(optimize == .Debug or optimize == .ReleaseSafe);

    const graph = modules.add(b, target, optimize);

    // Everything below is cocuyo's own build: the tests, the checks and the tools. A project that
    // depends on cocuyo stops here, before the tools request pepegrillo.
    if (b.pkg_hash.len != 0) return;
    const pepegrillo_dependency = b.lazyDependency("pepegrillo", .{}) orelse return;
    const pepegrillo = pepegrillo_dependency.module("pepegrillo");

    const install_step = b.getInstallStep();
    const test_step = b.step("test", "Run the lint and the graph check, then every unit test");
    const lint_step = lint.add(b, .{
        .source_directories = &source_directories,
        .rule_directories = &lint_rule_directories,
        .rule_files = &lint_rule_files,
        .exempt = &lint_exempt,
        .coverage = b.addExecutable(.{ .name = "lint_coverage", .root_module = host_module(b, "tools/lint_coverage.zig") }),
        .complexity = b.addExecutable(.{
            .name = "cognitive_complexity",
            .root_module = tool_module(b, pepegrillo, "tools/cognitive_complexity.zig"),
        }),
        .rules = b.addExecutable(.{
            .name = "lint",
            .root_module = tool_module(b, pepegrillo, "tools/lint/main.zig"),
        }),
    });
    test_step.dependOn(lint_step);

    const unit_test_modules = [_]coverage.Tests{
        .{ .name = "core", .module = graph.core },
        .{ .name = "wire", .module = graph.wire },
        .{ .name = "resolver", .module = graph.resolver },
        .{ .name = "config", .module = graph.config },
        .{ .name = "cache", .module = graph.cache },
        .{ .name = "dnssec", .module = graph.dnssec },
        .{ .name = "sim", .module = graph.sim },
        .{ .name = "cocuyo", .module = graph.cocuyo },
        .{ .name = "io", .module = graph.io },
        .{ .name = "doh", .module = graph.doh },
        .{ .name = "cocuyo_system", .module = graph.cocuyo_system },
    };
    for (unit_test_modules) |entry| {
        const unit_tests = b.addTest(.{ .name = entry.name, .root_module = entry.module });
        install_step.dependOn(&unit_tests.step);
        const run = &b.addRunArtifact(unit_tests).step;
        test_step.dependOn(run);
        add_narrow_test_step(b, entry.name).dependOn(run);
    }

    const tool_test_step = add_narrow_test_step(b, "tools");
    for (tool_test_roots) |root| {
        const tool_tests = b.addTest(.{
            .name = std.fs.path.stem(root),
            .root_module = tool_module(b, pepegrillo, root),
        });
        const tool_run = b.addRunArtifact(tool_tests);
        // In the root of the tree, which a tool's test may read, wherever `zig build` started.
        tool_run.setCwd(b.path("."));
        const run = &tool_run.step;
        test_step.dependOn(run);
        tool_test_step.dependOn(run);
    }

    test_step.dependOn(consumer_check.add(b, host_module(b, "tools/consumer_check.zig")));
    test_step.dependOn(readme_check.add(b, host_module(b, "tools/readme_check.zig")));
    test_step.dependOn(every_field.add(b, graph));
    test_step.dependOn(fill_check.add(b, host_module(b, "tools/fill_check/fill_check.zig")));
    // rotor drives the examples over a real loop and the comparison. A rotor asked for no mode
    // builds Debug, so it follows `-Drelease` as colibri does, and the comparison, ReleaseSafe
    // whatever `-Drelease` says, asks for its own. `lazyDependency` leaves both null until the
    // build has rotor, and what uses them adds nothing in that case.
    const rotor = b.lazyDependency("rotor", .{ .target = target, .release = release });
    const rotor_release = b.lazyDependency("rotor", .{ .target = target, .release = true });
    const colibri = b.lazyDependency("colibri", .{ .target = target, .release = release });
    // stdx, whose `platform` the DoT, DoQ and DoH examples detect the CPU's features with, and
    // whose `crypto` makes the context colibri's TLS takes (docs/design.md §16 decision 48, as
    // amended). Only this root build requests it, once it has rotor and colibri.
    // It asks what colibri asks, `.crypto = true` among it (colibri decision 174), so the build
    // holds one stdx, whose `crypto.Context` is the type colibri's TLS holds. The examples'
    // compile proves it: a second stdx, at another commit or with other options, would be a
    // second type, which colibri's TLS refuses.
    const stdx = if (rotor != null and colibri != null) b.lazyDependency("stdx", .{ .target = target, .release = release, .crypto = true }) else null;
    const stdx_module = if (stdx) |found| found.module("stdx") else null;
    test_step.dependOn(graph_check.add(b, host_module(b, "tools/graph_check.zig"), .{ .stdx = stdx, .colibri = colibri }));
    // ThreadSanitizer, over the comparison's tests and the two-engine example (Linux alone: Zig
    // 0.16 cannot build its runtime for arm64 macOS).
    const sanitize_thread = b.option(bool, "sanitize-thread", "Run the comparison's tests and the two-engine example under ThreadSanitizer (Linux)") orelse false;
    examples.add(b, graph, target, optimize, test_step, rotor, colibri, stdx_module, sanitize_thread);
    conformance.add(b, graph, target, optimize, test_step, rotor, colibri);
    bench.add(b, target, test_step, tool_test_step, rotor_release, sanitize_thread);
    const tla_tool = b.addExecutable(.{ .name = "tla", .root_module = tool_module(b, pepegrillo, "tools/tla.zig") });
    const replays = spec.add(b, target, test_step, tool_test_step, b.addExecutable(.{
        .name = "lean",
        .root_module = tool_module(b, pepegrillo, "tools/lean.zig"),
    }), tla_tool);
    dot.add(b, target, optimize, graph, test_step, .{ .rotor = rotor, .colibri = colibri, .stdx = stdx_module });
    quic.add(b, graph, colibri, test_step);
    add_coverage(b, &(unit_test_modules ++ replays), graph, colibri != null, test_step);
    doq.add(b, target, optimize, graph, test_step, .{ .rotor = rotor, .colibri = colibri, .stdx = stdx_module });
    doh.add(b, target, optimize, graph, test_step, .{ .rotor = rotor, .colibri = colibri, .stdx = stdx_module });
    dnssec_verifier.add(b, graph, test_step, stdx_module);
    dnslib.add(b, target, graph, test_step, tool_test_step);
    fuzz.add(b, target, graph, test_step, tool_test_step);
    orders.add(b, target, graph, test_step, tool_test_step);
    test_step.dependOn(add_hook_check_step(b, pepegrillo_dependency));
    guide.add(b, pepegrillo_dependency);
    instructions.add(b, tool_module(b, pepegrillo, "tools/instructions.zig"), tool_module(b, pepegrillo, "tools/instructions_dnssec.zig"), test_step);
    add_commit_lint_step(b, pepegrillo, install_step);
    add_tla_step(b, tla_tool);
    add_hooks_step(b);

    // In the gate as well: a file `zig fmt` would change fails the test step, not a review.
    const fmt = &b.addFmt(.{
        .paths = &(.{"build.zig"} ++ source_directories),
        .check = true,
    }).step;
    b.step("fmt", "Check formatting of every Zig source").dependOn(fmt);
    test_step.dependOn(fmt);

    const pre_push = b.step("pre-push", "Run the quick checks that .githooks/pre-push runs");
    pre_push.dependOn(fmt);
    pre_push.dependOn(lint_step);
}

/// `zig build coverage`: every module's tests the gate runs, the model replays' among them,
/// `cocuyo_quic`'s where the build resolved colibri, under kcov (build/coverage.zig).
fn add_coverage(b: *std.Build, entries: []const coverage.Tests, graph: modules.Graph, with_colibri: bool, test_step: *std.Build.Step) void {
    var covered: std.ArrayList(coverage.Tests) = .empty;
    covered.appendSlice(b.allocator, entries) catch @panic("OOM");
    if (with_colibri) {
        covered.append(b.allocator, .{ .name = "cocuyo_quic", .module = graph.io_quic }) catch @panic("OOM");
    }
    coverage.add(b, covered.items, host_module(b, "tools/coverage.zig"), test_step);
}

/// `zig build tla`: TLC over every model under spec/tla/, through pepegrillo's `tla` tool
/// (`tools/tla.zig`). It needs Java, and the pinned TLC, which the tool fetches once, so it runs
/// only when asked, as `zig build spec` does.
fn add_tla_step(b: *std.Build, tool: *std.Build.Step.Compile) void {
    const run = b.addRunArtifact(tool);
    run.setCwd(b.path("."));
    run.has_side_effects = true;
    if (b.args) |arguments| run.addArgs(arguments);
    b.step("tla", "Check the TLA+ models with TLC").dependOn(&run.step);
}

/// `zig build test-<name>`: the tests of one module, or of the tools, with nothing else in the
/// graph. `zig build test` is the check that must pass; these steps are the inner loop of a
/// mutation, which is run against the narrowest target that can catch it.
fn add_narrow_test_step(b: *std.Build, name: []const u8) *std.Build.Step {
    return b.step(
        b.fmt("test-{s}", .{name}),
        b.fmt("Run the {s} tests alone, with nothing else in the graph", .{name}),
    );
}

/// A module compiled for the build host in Debug: every tool, and nothing else.
fn host_module(b: *std.Build, root_source_file: []const u8) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(root_source_file),
        .target = b.graph.host,
        .optimize = .Debug,
    });
}

/// A host module that imports `pepegrillo`: every tool built on pepegrillo's engines.
fn tool_module(
    b: *std.Build,
    pepegrillo: *std.Build.Module,
    root_source_file: []const u8,
) *std.Build.Module {
    const module = host_module(b, root_source_file);
    module.addImport("pepegrillo", pepegrillo);
    return module;
}

/// `zig build hook-check`: .githooks/pre-push must be byte-identical to the hook of the pinned
/// pepegrillo. After a pepegrillo bump, copy the new hook over it.
fn add_hook_check_step(b: *std.Build, pepegrillo: *std.Build.Dependency) *std.Build.Step {
    const compare = b.addSystemCommand(&.{"cmp"});
    compare.addFileArg(pepegrillo.path("hooks/pre-push"));
    compare.addFileArg(b.path(pre_push_hook));
    const step = b.step(
        "hook-check",
        "Require " ++ pre_push_hook ++ " to match pepegrillo's hooks/pre-push; copy it when not",
    );
    step.dependOn(&compare.step);
    return step;
}

/// `zig build lint-commits`: the Conventional Commit rules of CLAUDE.md over the commits this
/// branch adds. Not part of `zig build test`: commit shape is a property of the history.
/// `zig build install-commit-lint` installs the linter alone, which .githooks/pre-push runs when
/// zig-out/bin/commit_lint is missing. `lint-commits` installs it too.
fn add_commit_lint_step(
    b: *std.Build,
    pepegrillo: *std.Build.Module,
    install_step: *std.Build.Step,
) void {
    const tool = b.addExecutable(.{
        .name = "commit_lint",
        .root_module = tool_module(b, pepegrillo, "tools/commit_lint.zig"),
    });
    const install_tool = b.addInstallArtifact(tool, .{});
    install_step.dependOn(&install_tool.step);
    const install_tool_step = b.step("install-commit-lint", "Install the commit-message linter alone");
    install_tool_step.dependOn(&install_tool.step);
    const run = b.addRunArtifact(tool);
    run.addArgs(&.{ "--range", commit_lint_range });
    const step = b.step("lint-commits", "Check the commit messages this branch adds");
    step.dependOn(&run.step);
    // The hook runs the installed linter and builds it only when it is missing, so a linter
    // installed before a rule changed would check the old rule (§17 question 112). Each run of
    // this step installs the linter it ran, so the hook's copy is the current one.
    step.dependOn(&install_tool.step);
}

fn add_hooks_step(b: *std.Build) void {
    const run = b.addSystemCommand(&.{ "git", "config", "core.hooksPath", hooks_directory });
    const step = b.step("hooks", "Point this clone's core.hooksPath at " ++ hooks_directory);
    step.dependOn(&run.step);
}
