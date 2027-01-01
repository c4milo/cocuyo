//! The constants of `cocuyo_system`: where a system keeps its DNS settings (docs/design.md §16
//! decision 71).

/// The configuration of the resolver (`resolv.conf(5)`).
pub const resolv_conf_path = "/etc/resolv.conf";

/// The table of host names (`hosts(5)`).
pub const hosts_path = "/etc/hosts";

/// The environment variable that changes the options of `resolv.conf` (`resolv.conf(5)`).
pub const res_options_variable = "RES_OPTIONS";

/// The environment variable that replaces the search list of `resolv.conf` (`resolv.conf(5)`).
pub const localdomain_variable = "LOCALDOMAIN";
