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

## Version confirmation (waves 26-27)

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

Wave 27 accounted for the remaining nine `cve/` templates, so all
25 now declare a version block -- without inventing ranges where
none is reliable.  Three modes (`mode:` in the block):

- `range` (default, 21 templates): as above.  The vendor build
  schemes wave 26 deferred are now expressed as per-train bands:
  Citrix build numbers (`13.0 build 47.24`, joined from a
  `(?P<build>...)` capture group), Exchange CU build bands,
  Ivanti `9.1R18.4`/`22.6R2.2` R-trains, PAN-OS per-maintenance-
  release hotfix bands (`10.2.8-h3`), and vCenter update trains
  (`8.0U2d`, also spelled `8.0 Update 2d`).  An optional
  `inconclusive:` range marks builds the vendor never evaluated
  (Citrix before 10.5, Exchange before 15.0, vCenter before 7.0,
  the Ivanti 22.6R1 train whose fixed build is not reliably
  known): observed there grades POSSIBLE with the reason recorded,
  never suppressed as patched and never confirmed.
- `disclosure` (nginx, Tomcat, WordPress readme): the disclosed
  version is itself the finding, so any observed version confirms
  and none observed stays POSSIBLE.  There is no patched state.
- `unobservable` (ServiceNow): named release families
  (Yokohama/Zurich/Australia/Brazil) with patch, hot-fix and week
  qualifiers cannot be graded from the sign-in surface, and the
  fixed-build lists differ per family and week.  The block must
  carry a documented `reason:`; any build string found is recorded
  verbatim and the match is always capped at POSSIBLE -- never
  VERIFIED, never suppressed.

Known limits: most gateway portals (Citrix, Ivanti, PAN-OS,
vCenter, Exchange autodiscover) usually disclose no version
unauthenticated, so those templates normally grade fingerprint-only
POSSIBLE and only confirm/refute when a version is actually present
in the probe response (anchored to the product name, so a stray
library version cannot refute).  Fixed backports on a parallel
release train can still confirm when the version number alone
cannot distinguish the trains (e.g. Jenkins LTS backports inside
the weekly-numbered range); the finding metadata records the
observed version and range so a reviewer can overrule.  vCenter
dotted build forms (`8.0.2.00400`) are deliberately not extracted:
they cannot distinguish `8.0U2c` from the fixed `8.0U2d`.
