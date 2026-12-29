# WebRipper template corpus

44 original HTTP check templates written for WebRipper (own wording, no
third-party template text). Categories:

- `exposure/` — files and configs that should never be web-readable
- `debug/` — diagnostic and admin surfaces left reachable
- `cve/` — benign version/path fingerprints for known-vulnerable stacks
  (presence checks only; no exploitation payloads)
- `misconfig/` — common hardening mistakes

Every template carries matchers plus a negative-control request, so a
match only grades VERIFIED when the control does not match. Select with
`--template-corpus` plus `--template-tags`, `--template-severity` or
`--template-kev-only`. CVE templates carry `classification.cve-id`, so
KEV selection works against local intel.
