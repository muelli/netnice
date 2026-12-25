Output of `restic version`
--------------------------

restic 0.x.y (fill in)

What should restic do differently? Which functionality do you think we should add?
----------------------------------------------------------------------------------

Two global options to mark restic's backend connections as low priority traffic:

- `--dscp VALUE` (and `RESTIC_DSCP`): sets the DSCP value of the connections,
  as a name such as `CS1` or `LE` (RFC 8622), or a number from 0 to 63.
- `--tcp-congestion NAME` (and `RESTIC_TCP_CONGESTION`): sets the TCP congestion
  control, for example `lp` or `bbr` (Linux, FreeBSD and Solaris).

Both would apply to the HTTP-based backends (REST, S3, Azure, GCS, B2 and Swift),
through `net.Dialer.Control` in `internal/backend/http_transport.go`. SFTP can
already do this with the `IPQoS` option of SSH. An invalid or unavailable value
would fail once at startup with a clear error, not on every connection.

I have a working prototype (about 150 lines of code, plus tests and docs) and would open
a pull request if you are open to the idea.

AI usage: Claude Code helped me write the prototype and draft this issue.

What are you trying to do? What problem would this solve?
---------------------------------------------------------

Backups over a slow uplink fill the upload queue, so video calls and browsing
suffer while restic runs. `--limit-upload` helps, but it caps the rate even when
nothing else needs the link. With a DSCP mark, a queueing discipline that honours
it (for example cake with diffserv4, or the background queue of Wi-Fi) sends
restic's traffic after everything else, so restic still gets the full link when
it is idle.

Did restic help you today? Did it make you happy in any way?
------------------------------------------------------------

(optional)
