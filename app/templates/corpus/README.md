# WebRipper template corpus

192 original HTTP check templates written for WebRipper (own wording, no
third-party template text). Categories:

- `exposure/` — files and configs that should never be web-readable
- `debug/` — diagnostic and admin surfaces left reachable
- `cve/` — benign version/path fingerprints for known-vulnerable stacks
  (presence checks only; no exploitation payloads)
- `misconfig/` — common hardening mistakes (headers, cookies, CORS)
- `api/` — API documentation, GraphQL and unauthenticated API surfaces
- `cloud/` — cloud metadata proxies, storage listing, orchestrator and
  registry APIs left reachable
- `auth/` — OAuth/OIDC/SAML discovery and authentication surfaces

Every template carries matchers plus a negative-control request, so a
match only grades VERIFIED when the control does not match. Select with
`--template-corpus` plus `--template-tags`, `--template-severity` or
`--template-kev-only`. CVE templates carry `classification.cve-id`, so
KEV selection works against local intel.

Wave 25 added 38 templates derived clean-room from the refreshed intel
class mix (WordPress, panels, unauthenticated devops/AI surfaces,
exposure, and KEV product fingerprints): presence/fingerprint checks
only, own wording and matchers, no third-party template text.

## Version confirmation (wave 26)

A fingerprint match alone cannot tell a vulnerable product from a
patched one -- both serve the same sign-in page.  A template request
may therefore declare a `version:` block next to its matchers:

```yaml
    version:
      product: TeamCity
      affected: '<2023.11.4'
      fixed-in: '2023.11.4'
      extract:
        - type: body            # header | body | meta | json
          regex: 'TeamCity[^0-9]{0,20}([0-9]{4}\.[0-9]+\.[0-9]+)'
        - type: header
          header: X-Jenkins     # regex optional; whole value is parsed
        - type: meta
          name: ajs-version-number
        - type: json
          path: version.number
```

`affected` is a range spec: `<`, `<=`, `>`, `>=`, `==`, `!=`, bare
equality, `1.2.x` wildcards, `a - b` / `a..b` inclusive ranges,
comma/space AND clauses and `||` OR groups for multi-branch fixes
(e.g. Confluence).  Comparison is semver-ish: numeric segments compare
numerically, missing segments are zero, `v` prefixes and `+build`
metadata are ignored, prerelease markers sort before the release and
vendor post-release markers (`-h3`, `R2`, `U2`, patch letters) after
it.  Extraction regexes capture group 1 (or a `(?P<version>...)`
group) and pass the same ReDoS screen as matchers.  The block may also
sit at template top level as a fallback for every request; an invalid
block is dropped with a recorded skip reason and the template still
runs fingerprint-only.

Grading for a version-checked template:

- observed version inside `affected` (and below `fixed-in`):
  **confirmed** -- VERIFIED when the negative control also passes,
  LIKELY when no control could run, POSSIBLE on a catch-all host;
- observed version at/after `fixed-in` or outside `affected`:
  **refuted** -- the match is suppressed (recorded in
  `suppressed_matches` with the reason, before any negative-control
  request is spent), never reported as a finding;
- no version observable, or sources disagree: fingerprint-only
  **POSSIBLE**, even when the negative control passes -- a patched
  product matches the same surface, so the fingerprint alone no
  longer verifies.

Templates without a `version:` block grade exactly as before.
16 of the 25 `cve/` templates declare version checks (Apache httpd,
Jenkins, TeamCity, Confluence, GitLab, Drupal, CrushFTP,
ScreenConnect, PaperCut, OFBiz, GoAnywhere, MOVEit, GLPI, FortiOS,
F5 BIG-IP); the rest expose no reliable version on the probed surface
or use vendor build schemes (Citrix/Exchange/vCenter update letters,
PAN-OS hotfixes) where a range would mislead.  Known limit: fixed
backports on a parallel release train can still confirm when the
version number alone cannot distinguish the trains (e.g. Jenkins LTS
backports inside the weekly-numbered range); the finding metadata
records the observed version and range so a reviewer can overrule.
