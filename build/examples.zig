//! The worked examples. build.zig stays short (CLAUDE.md, Layout), so the wiring is here.
//!
//! `zig build test` compiles every example it can without running it. An example that stopped
//! compiling would otherwise rot quietly, and an example that does not compile is worse than no
//! example: it is documentation that lies.
//!
//! Two of them are driven by rotor, an event loop of its own. rotor is a dependency of those
//! examples and of nothing else: not of the library, not of the tests. It is lazy, so a build that
//! does not ask for them never resolves it, and cocuyo's own graph never names it (`zig build
//! graph-check`). rotor exports one module and chooses its own backend by host, so nothing here
//! knows whether an example ends up on io_uring or on kqueue.
const std = @import("std");
const modules = @import("modules.zig");
const bench = @import("bench.zig");

const Example = struct {
    /// The step and binary name: `zig build example-<name>`.
    name: []const u8,
    root: []const u8,
    summary: []const u8,
};

const examples = [_]Example{
    .{
        .name = "udp-blocking",
        .root = "examples/udp_blocking.zig",
        .summary = "One lookup over a UDP socket, on std.Io: -- <name>",
    },
};

/// The rotor example, added only when rotor resolved and the target has a backend.
const rotor_example: Example = .{
    .name = "udp-rotor",
    .root = "examples/udp_rotor.zig",
    .summary = "One lookup over rotor's completion-based loop: -- <name>",
};

/// Two engines on two threads, each on its own rotor loop (docs/design.md §24 step 6). It runs the
/// engine, which is not a module of the library a consumer binds rotor into here, so it is built
/// privately against rotor, as `build/doq.zig` builds it.
const threads_example: Example = .{
    .name = "threads-rotor",
    .root = "examples/threads_rotor.zig",
    .summary = "Two engines on two threads, each on its own rotor loop, resolving at once",
};

/// What the engine examples share, read from text and written as text. Their own tests run with the
/// gate, since the examples themselves are only built, and a parser there that reads a server
/// wrongly makes every example that takes one wrong.
const shared_roots = [_][]const u8{ "examples/server_text.zig", "examples/answer_text.zig" };

/// What the DoT, DoQ and DoH examples state of the CPU (docs/design.md §16 decision 48, as
/// amended). Its tests read stdx's `platform` and `crypto`, so they run where the build resolved
/// stdx.
const cpu_root = "examples/cpu_text.zig";

/// What the engine examples validate under, with the word `dnssec` (docs/design.md §25 step 15).
/// It reads `cocuyo_dnssec`, chapulin's verifier, so its tests run where the build resolved
/// colibri.
const trust_root = "examples/trust_text.zig";

/// The engine over plain DNS, UDP or TCP, on rotor's loop. It runs the engine, which is built
/// privately against rotor here, as the two-engine example's is.
const cleartext_example: Example = .{
    .name = "cleartext-rotor",
    .root = "examples/cleartext_rotor.zig",
    .summary = "Lookups over plain DNS through the engine on rotor's loop: -- [dnssec <anchors>] <name>[/TYPE][+...][,...] <address>[:<port>] [udp | tcp]",
};

/// The engine on a reactor of the program's, beside a timer (docs/design.md §16 decision 70).
const attached_example: Example = .{
    .name = "attached-rotor",
    .root = "examples/attached_rotor.zig",
    .summary = "Lookups on a rotor reactor beside other work of the program: -- <address>[:<port>] <name>[/TYPE]...",
};

/// The addresses of a host through the engine (docs/design.md §16 decision 72).
const addresses_example: Example = .{
    .name = "addresses-rotor",
    .root = "examples/addresses_rotor.zig",
    .summary = "The IPv4 and IPv6 addresses of a host, with the system's settings: -- <name>",
};

pub fn add(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
    rotor: ?*std.Build.Dependency,
    colibri: ?*std.Build.Dependency,
    stdx: ?*std.Build.Module,
    sanitize_thread: bool,
) void {
    // Built for another target with `-Dtarget`, an example cannot run where it was built, and
    // `tools/search_order/run.sh` runs it in a container instead: this puts it in the prefix.
    const install = b.step("examples", "Install the worked examples into the prefix's bin/");
    for (examples) |example| {
        const module = add_one(b, graph.cocuyo, target, optimize, test_step, install, example);
        module.addImport("cocuyo_system", graph.cocuyo_system);
    }
    add_rotor(b, graph, target, optimize, test_step, install, rotor);
    add_attached(b, graph, target, optimize, test_step, install, rotor);
    add_threads(b, graph, target, optimize, test_step, install, rotor, sanitize_thread);
    add_cleartext(b, graph, target, optimize, test_step, install, rotor, colibri);
    // `zig build test-examples`: the shared files' tests alone, which a mutation of them is
    // measured against.
    const examples_step = b.step("test-examples", "Run the tests of the files the examples share, alone");
    for (shared_roots) |root| {
        const module = b.createModule(.{ .root_source_file = b.path(root), .target = target, .optimize = optimize });
        module.addImport("cocuyo", graph.cocuyo);
        const tests = b.addTest(.{ .name = std.fs.path.stem(root), .root_module = module });
        const run = &b.addRunArtifact(tests).step;
        test_step.dependOn(run);
        examples_step.dependOn(run);
    }
    if (colibri != null) {
        const module = b.createModule(.{ .root_source_file = b.path(trust_root), .target = target, .optimize = optimize });
        module.addImport("cocuyo", graph.cocuyo);
        module.addImport("cocuyo_dnssec", graph.cocuyo_dnssec);
        const run = &b.addRunArtifact(b.addTest(.{ .name = std.fs.path.stem(trust_root), .root_module = module })).step;
        test_step.dependOn(run);
        examples_step.dependOn(run);
    }
    const stdx_module = stdx orelse return;
    const module = b.createModule(.{ .root_source_file = b.path(cpu_root), .target = target, .optimize = optimize });
    module.addImport("stdx", stdx_module);
    const run = &b.addRunArtifact(b.addTest(.{ .name = std.fs.path.stem(cpu_root), .root_module = module })).step;
    test_step.dependOn(run);
    examples_step.dependOn(run);
}

fn add_one(
    b: *std.Build,
    cocuyo: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
    install: *std.Build.Step,
    example: Example,
) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path(example.root),
        .target = target,
        .optimize = optimize,
    });
    module.addImport("cocuyo", cocuyo);
    const exe = b.addExecutable(.{ .name = example.name, .root_module = module });
    test_step.dependOn(&exe.step);
    install.dependOn(&b.addInstallArtifact(exe, .{}).step);

    const run = b.addRunArtifact(exe);
    if (b.args) |arguments| run.addArgs(arguments);
    const step = b.step(b.fmt("example-{s}", .{example.name}), example.summary);
    step.dependOn(&run.step);
    return module;
}

/// rotor exports one module and picks its own backend by host, so this adds these examples
/// only where rotor has a backend to pick: Linux and Darwin. Elsewhere there is no example rather
/// than an example that does not compile.
fn add_rotor(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
    install: *std.Build.Step,
    rotor: ?*std.Build.Dependency,
) void {
    const dependency = rotor orelse return;
    switch (target.result.os.tag) {
        .linux, .macos, .ios, .tvos, .watchos, .visionos => {},
        else => return,
    }
    const module = add_one(b, graph.cocuyo, target, optimize, test_step, install, rotor_example);
    module.addImport("rotor", dependency.module("rotor"));
    module.addImport("cocuyo_system", graph.cocuyo_system);
    const addresses = add_one(b, graph.cocuyo, target, optimize, test_step, install, addresses_example);
    addresses.addImport("rotor", dependency.module("rotor"));
    addresses.addImport("io", engine_over(b, graph, target, optimize, dependency));
    addresses.addImport("cocuyo_system", graph.cocuyo_system);
}

/// `zig build test-io-rotor`, the tests of an `.attached` engine, and its example. The twin cannot run
/// that engine because it has no reactor (docs/design.md §16 decision 70). The tests' responder is the
/// two-engine example's.
fn add_attached(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
    install: *std.Build.Step,
    rotor: ?*std.Build.Dependency,
) void {
    const dependency = rotor orelse return;
    switch (target.result.os.tag) {
        .linux, .macos, .ios, .tvos, .watchos, .visionos => {},
        else => return,
    }
    const tested = engine_over(b, graph, target, optimize, dependency);
    tested.addImport("responder", responder_over(b, graph, target, optimize));
    tested.link_libc = true;
    const run = &b.addRunArtifact(b.addTest(.{ .name = "io-rotor", .root_module = tested })).step;
    b.step("test-io-rotor", "Run the engine's tests on a rotor reactor, over the loopback").dependOn(run);
    test_step.dependOn(run);

    const module = add_one(b, graph.cocuyo, target, optimize, test_step, install, attached_example);
    module.addImport("rotor", dependency.module("rotor"));
    module.addImport("io", engine_over(b, graph, target, optimize, dependency));
}

/// The engine over rotor itself, built for one program alone.
fn engine_over(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    rotor: *std.Build.Dependency,
) *std.Build.Module {
    const engine = b.createModule(.{ .root_source_file = b.path(modules.roots.io), .target = target, .optimize = optimize });
    engine.addImport("cocuyo", graph.cocuyo);
    modules.add_internal(engine, graph);
    engine.addImport("rotor", rotor.module("rotor"));
    return engine;
}

/// The name server that a program asks over the loopback. Its reply reads the query with the internal
/// `wire`, which the example itself never names: its own code keeps to the public surface
/// (docs/design.md §20).
fn responder_over(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const responder = b.createModule(.{ .root_source_file = b.path("examples/responder.zig"), .target = target, .optimize = optimize });
    responder.addImport("core", graph.core);
    responder.addImport("wire", graph.wire);
    return responder;
}

/// The two-engine example, where rotor has a backend. Under `-Dsanitize-thread` it is built in
/// Debug from a graph whose every module is instrumented, with LLVM, since Zig 0.16's own x86_64
/// backend instruments nothing, and it runs only after the planted race of the comparison's
/// control is reported, so the sanitizer's silence over it means something.
fn add_threads(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
    install: *std.Build.Step,
    rotor: ?*std.Build.Dependency,
    sanitize_thread: bool,
) void {
    const dependency = rotor orelse return;
    switch (target.result.os.tag) {
        .linux, .macos, .ios, .tvos, .watchos, .visionos => {},
        else => return,
    }
    const used = if (sanitize_thread) modules.add_sanitized(b, target) else graph;
    const mode: std.builtin.OptimizeMode = if (sanitize_thread) .Debug else optimize;
    const engine = engine_over(b, used, target, mode, dependency);
    engine.sanitize_thread = sanitize_thread;
    const module = b.createModule(.{ .root_source_file = b.path(threads_example.root), .target = target, .optimize = mode });
    module.addImport("cocuyo", used.cocuyo);
    module.addImport("rotor", dependency.module("rotor"));
    module.addImport("io", engine);
    module.addImport("responder", responder_over(b, used, target, mode));
    // The responder's socket is libc's, as the bench's is.
    module.link_libc = true;
    module.sanitize_thread = sanitize_thread;
    const use_llvm: ?bool = if (sanitize_thread) true else null;
    const exe = b.addExecutable(.{ .name = threads_example.name, .root_module = module, .use_llvm = use_llvm });
    test_step.dependOn(&exe.step);
    install.dependOn(&b.addInstallArtifact(exe, .{}).step);
    const run = b.addRunArtifact(exe);
    if (sanitize_thread) {
        run.setEnvironmentVariable("TSAN_OPTIONS", "halt_on_error=1");
        run.step.dependOn(bench.sanitizer_control(b, target, use_llvm));
    }
    const step = b.step(b.fmt("example-{s}", .{threads_example.name}), threads_example.summary);
    step.dependOn(&run.step);
}

/// The engine over plain DNS, where rotor has a backend and colibri resolved: the word `dnssec`
/// validates over chapulin's verifier.
fn add_cleartext(
    b: *std.Build,
    graph: modules.Graph,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
    install: *std.Build.Step,
    rotor: ?*std.Build.Dependency,
    colibri: ?*std.Build.Dependency,
) void {
    const dependency = rotor orelse return;
    if (colibri == null) return;
    switch (target.result.os.tag) {
        .linux, .macos, .ios, .tvos, .watchos, .visionos => {},
        else => return,
    }
    const engine = engine_over(b, graph, target, optimize, dependency);
    const module = add_one(b, graph.cocuyo, target, optimize, test_step, install, cleartext_example);
    module.addImport("rotor", dependency.module("rotor"));
    module.addImport("io", engine);
    module.addImport("cocuyo_dnssec", graph.cocuyo_dnssec);
}
