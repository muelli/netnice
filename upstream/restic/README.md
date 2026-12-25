# restic: --dscp and --tcp-congestion (draft, not yet posted)

A proposed restic feature: two global options that mark the connections to
HTTP-based backends as low priority traffic.

- `issue.md`: draft of the feature request, in restic's issue template. Post it
  first and wait for a maintainer's answer (restic's CONTRIBUTING.md).
- `restic-dscp-tcp-congestion.diff`: the prototype, against restic master
  c1812b9fb6f13c8ca8ba9edc47af12fb32da57ca (24 December 2026).

To apply and test it:

```sh
git clone https://github.com/restic/restic && cd restic
git checkout -b dscp-tcp-congestion c1812b9fb6f13c8ca8ba9edc47af12fb32da57ca
git apply ../restic-dscp-tcp-congestion.diff
go test ./internal/backend/ ./internal/global/
```

If master has moved on, try `git apply --3way` on a current master instead.

Before posting:

- Fill in `restic version` in the issue.
- Rename `changelog/unreleased/issue-XXXX` to the issue number and fix its
  two links.
- restic's AI policy: disclose AI use (the draft does), no AI co-author
  trailer in the commit, and review and understand the code yourself.
- Not tested: IPv6 (no IPv6 in the test container), macOS, Windows, and
  restic's golangci-lint.
