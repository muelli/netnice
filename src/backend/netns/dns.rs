// SPDX-License-Identifier: AGPL-3.0-or-later
//! A resolv.conf for the namespace. The namespace has its own loopback device, so a resolver
//! on a host loopback address (for example systemd-resolved on 127.0.0.53) is not reachable.
//! The helper forwards DNS queries to the host resolver from a different address.

use std::net::IpAddr;

/// pasta forwards DNS queries to this address with --dns-forward. Podman uses the same address.
pub const PASTA_SERVER: &str = "169.254.1.1";
/// The built-in DNS forwarder of slirp4netns.
pub const SLIRP_SERVER: &str = "10.0.2.3";

/// Return the resolv.conf for the namespace, or None if the host file works there.
pub fn namespace_resolv_conf(server: &str) -> Option<Vec<u8>> {
    let host = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let content = rewrite(&host, server)?;
    log::debug!("the host resolver is on a loopback address; the namespace uses {server}");
    Some(content.into_bytes())
}

/// Replace loopback nameservers with `server`. Keep all other lines.
fn rewrite(host: &str, server: &str) -> Option<String> {
    let mut out = String::new();
    let mut replaced = false;
    for line in host.lines() {
        let mut words = line.split_whitespace();
        let loopback = words.next() == Some("nameserver")
            && words
                .next()
                .and_then(|addr| addr.split('%').next()?.parse::<IpAddr>().ok())
                .is_some_and(|addr| addr.is_loopback());
        if !loopback {
            out.push_str(line);
            out.push('\n');
        } else if !replaced {
            out.push_str(&format!("nameserver {server}\n"));
            replaced = true;
        }
    }
    replaced.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_a_file_without_loopback_resolvers() {
        assert_eq!(rewrite("nameserver 8.8.8.8\noptions edns0\n", "10.0.2.3"), None);
        assert_eq!(rewrite("# nameserver 127.0.0.1\n", "10.0.2.3"), None);
    }

    #[test]
    fn replaces_loopback_resolvers_once() {
        let host = "# stub\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 9.9.9.9\nsearch lan\n";
        let want = "# stub\nnameserver 169.254.1.1\nnameserver 9.9.9.9\nsearch lan\n";
        assert_eq!(rewrite(host, "169.254.1.1").as_deref(), Some(want));
    }
}
