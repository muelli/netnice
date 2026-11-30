// SPDX-License-Identifier: AGPL-3.0-or-later
//! Wait until the TCP data that COMMAND queued has left the namespace.
//! The kernel sends this data after COMMAND exits. Without the helper, the data is lost.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

use crate::error::{Context, Result};

/// Stop the wait if the queues do not change for this time.
const STALL: Duration = Duration::from_secs(10);

// TCP states that wait for the peer to acknowledge a FIN.
const FIN_WAIT1: u8 = 0x04;
const LAST_ACK: u8 = 0x09;
const CLOSING: u8 = 0x0b;

/// The TCP tables of the namespace. An open file keeps its network namespace, so the
/// tables stay readable after all processes in the namespace exit.
pub struct TcpTables {
    files: Vec<File>,
}

impl TcpTables {
    pub fn open(pid: libc::pid_t) -> Result<Self> {
        let path = |name: &str| format!("/proc/{pid}/net/{name}");
        let mut files = vec![File::open(path("tcp")).with_context(|| format!("cannot open {}", path("tcp")))?];
        // The table for IPv6 does not exist if the kernel has no IPv6.
        files.extend(File::open(path("tcp6")).ok());
        Ok(TcpTables { files })
    }

    /// Wait until no socket has data or a FIN to send. Stop if nothing changes for a time.
    pub fn wait_until_sent(&mut self) {
        let mut last = self.pending();
        let mut changed = Instant::now();
        if last != (0, 0) {
            log::info!("waiting until the namespace sends {} queued bytes", last.0);
        }
        while last != (0, 0) {
            if changed.elapsed() >= STALL {
                log::warn!("{} queued bytes did not leave the namespace; they are lost", last.0);
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
            let now = self.pending();
            if now != last {
                (last, changed) = (now, Instant::now());
            }
        }
    }

    /// Return the queued bytes and the number of closing sockets.
    fn pending(&mut self) -> (u64, usize) {
        let mut total = (0, 0);
        for file in &mut self.files {
            let mut text = String::new();
            if file.seek(SeekFrom::Start(0)).and_then(|_| file.read_to_string(&mut text)).is_err() {
                continue;
            }
            let (bytes, closing) = parse(&text);
            total = (total.0 + bytes, total.1 + closing);
        }
        total
    }
}

/// Parse /proc/net/tcp or tcp6. Return the bytes in the send queues and the number of sockets
/// that wait for the peer to acknowledge a FIN.
fn parse(table: &str) -> (u64, usize) {
    let mut out = (0, 0);
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(state), Some(queues)) = (fields.get(3), fields.get(4)) else { continue };
        let state = u8::from_str_radix(state, 16).unwrap_or(0);
        let tx = queues.split(':').next().and_then(|q| u64::from_str_radix(q, 16).ok()).unwrap_or(0);
        out.0 += tx;
        out.1 += usize::from(matches!(state, FIN_WAIT1 | LAST_ACK | CLOSING));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_queued_bytes_and_closing_sockets() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0
   1: 0202000C:A1B2 0102000C:1F90 04 00010000:00000000 01:00000014 00000000  1000
   2: 0202000C:A1B4 0102000C:1F90 01 00000010:00000000 00:00000000 00000000  1000
   3: 0202000C:A1B6 0102000C:1F90 06 00000000:00000000 03:00000014 00000000     0";
        assert_eq!(parse(table), (0x10010, 1));
        assert_eq!(parse(table.lines().next().unwrap()), (0, 0));
    }
}
