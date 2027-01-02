//! The engine's tests on the twin, listed for `io.zig`. Split out of it by the file-length rule.

test {
    _ = @import("io_sim_test.zig");
    _ = @import("io_sim_servers_test.zig");
    _ = @import("io_sim_datagram_test.zig");
    _ = @import("io_sim_timer_test.zig");
    _ = @import("io_tcp_test.zig");
    _ = @import("io_tcp_cause_test.zig");
    _ = @import("io_kept_test.zig");
    _ = @import("io_tcp_wait_test.zig");
    _ = @import("io_tcp_frame_test.zig");
    _ = @import("io_lifecycle_test.zig");
    _ = @import("io_lifecycle_cache_test.zig");
    _ = @import("io_trust_test.zig");
    _ = @import("io_tls_test.zig");
    _ = @import("io_tls_failing_test.zig");
    _ = @import("io_tls_cause_test.zig");
    _ = @import("io_request_test.zig");
    _ = @import("io_request_failure_test.zig");
    _ = @import("io_channel_test.zig");
    _ = @import("io_channel_link_test.zig");
    _ = @import("io_context_test.zig");
    _ = @import("io_quic_test.zig");
    _ = @import("io_threads_test.zig");
    _ = @import("io_addresses_test.zig");
}
