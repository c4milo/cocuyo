//! DNSSEC's verifier over chapulin, through stdx's `crypto.dnssec` (docs/design.md §25 step 10,
//! §16 decision 35 as amended). stdx is a lazy dependency, so the build adds nothing until it is
//! fetched, and neither the library's tests nor a consumer that does not validate needs chapulin.
//!
//! The verifier is `cocuyo_dnssec`, a module the build registers. Its tests use that module, with
//! stdx's module bound into it here as a consumer binds it, at the commit and with the options
//! colibri asks for (colibri's decision 174).
const std = @import("std");
const modules = @import("modules.zig");

/// `zig build test-cocuyo_dnssec`, the verifier's tests over the RFCs' examples. The gate runs
/// them, so a stdx or a chapulin that breaks a check fails it.
pub fn add(b: *std.Build, graph: modules.Graph, test_step: *std.Build.Step, stdx: ?*std.Build.Module) void {
    const resolved = stdx orelse return;
    graph.cocuyo_dnssec.addImport("stdx", resolved);
    // The tests read cocuyo's `dnssec` too, its signed data and its validator, through a root of
    // their own, so no module a consumer imports carries them.
    const root = b.createModule(.{
        .root_source_file = b.path("io/io_dnssec_test.zig"),
        .target = graph.cocuyo_dnssec.resolved_target,
        .optimize = graph.cocuyo_dnssec.optimize,
    });
    root.addImport("cocuyo", graph.cocuyo);
    root.addImport("core", graph.core);
    root.addImport("wire", graph.wire);
    root.addImport("cocuyo_dnssec", graph.cocuyo_dnssec);
    root.addImport("validation", graph.dnssec);
    const tests = b.addTest(.{ .name = "cocuyo_dnssec", .root_module = root });
    const run = &b.addRunArtifact(tests).step;
    b.step("test-cocuyo_dnssec", "Run the DNSSEC verifier's tests, over stdx's crypto.dnssec").dependOn(run);
    test_step.dependOn(run);
}
