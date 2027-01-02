# Changelog

All notable changes to WebRipper are recorded here. The version below is
`app.__version__`, the single source of truth for the package version,
`webripper --version`, and the distribution metadata.

## Unreleased

Wave 57 lane A (universal negative control): proof-gated VERIFIED
findings must now carry a negative control that ran and stayed silent
(benign/random/bogus/twin), enforced generically in the receipt truth
kernel whatever scanner/validator produced the finding. Missing,
inconclusive, or fired controls downgrade to POSSIBLE
(`missing_negative_control` / `negative_control_inconclusive` /
`negative_control_fired`); legacy control shapes already in the tree
are interpreted, and a quote present in a captured baseline body counts
as fired even if silence was claimed. Tests:
tests/test_wave57_negative_control.py.

Wave 57 lane B (exchange-bound evidence): proof-gated VERIFIED HTTP
findings must now bind to real traffic-ledger exchange IDs -- receipt
quote verbatim in a bound exchange's snippet/headers, captured-response
hash identical to a bound exchange, or an explicitly claimed exchange
corroborating host/status (deep-quote and differential proofs). A
same-URL exchange alone no longer binds; unbound/forged claims
downgrade to POSSIBLE at ledger finalization and in any report
(HTML/JSON/SARIF/renderers) carrying the exchange ledger, with
`exchange_bound`/`exchange_binding` flags and summary counts. Reports
without a ledger flag `unverified_no_ledger`; non-HTTP and
non-proof-tier VERIFIED findings are exempt. Tests:
tests/test_wave57_exchange_evidence.py.

Wave 55 lane B (Juice header/SVG): forwarding-header stored
reflection now sweeps six generic canary markup families
(svg/img/iframe-javascript/details/math/input) instead of one
shape, matches reflections inside decoded JSON string values
(quoted shapes are transport-escaped in raw JSON), attributes
which forwarding header is actually trusted, prunes dead
writer/identity routes, and verifies cleanup by re-reading
after the clean overwrite (residue ledger when unverified).
SVG upload: script+onload canary, image/svg+xml part-type
retry, response-declared plus generic retrieval locations,
anonymous-then-authenticated retrieval. Live Juice authorized
fresh DB x2: 40/118 both (solved set identical to Wave 54),
613/63 VERIFIED and 615/64 (Wave 54: 616/64; deltas are known
run variance), header finding LIKELY with all six families
surviving, trusted header True-Client-IP only, cleanup
verified and canary absent from DB; SVG still LIKELY live
(accepted, no retrieval location serves it). Tests:
tests/test_wave55_juice_header_svg.py.

Wave 54: gated live runs executed (Juice rerun, first DVGA run,
installed-wheel smoke). Juice authorized held 40/118 challenges,
64 VERIFIED; Wave 46 SVG-upload proof fired live (LIKELY), and
the forwarding-header stored-reflection check now also calls
discovered/synthesized save-login-ip writer endpoints (GET+POST),
checks writer responses, and re-reads identity endpoints after a
clean re-login (token-cached login metadata) -- live Juice:
615 -> 616 findings, +1 LIKELY header-reflection, canary cleaned.
DVGA 2.2.0 first live scan: 84 findings, 11 VERIFIED (10 unique
GraphQL classes incl. HIGH SQLi); deep scenarios (cmdi, SSRF,
stored XSS, JWT forge, file write) missed, recorded as limits.
State-flip GET routes (/difficulty/<mode>, /start_over) joined
the destructive-path guard after the crawler followed both DVGA
difficulty links; rerun 81 findings/11 VERIFIED, guard endpoints
gone. Wheel smoke PASS: webripper-6.5.0 wheel installs in a
fresh venv, console script --version/checks list/help and a tiny
live scan all work, no missing data files. Tests:
tests/test_wave54_live_gated.py.

Wave 53: authenticated root-seed discovery. Crawler auth merge
now falls back to identity A cookie/token when no operator
cookie/token is set (identity-only scans previously crawled
anonymous), and authenticated crawls get a depth floor of 3 at
the standard depth 2 (root seed previously stopped at the
post-login landing page, recording its links without visiting
the authenticated area). Live AltoroJ root-seeded, identity-A
cookie only: 99 findings/3 VERIFIED (pages 31, forms 34) ->
123/7 (pages 54, forms 60), bank surface incl. transfer
reached, session alive after scan. Tests:
tests/test_wave53_root_seed_auth.py.

Wave 52: destructive/session-ending path guards now treat
server-page extensions as terminators (logout.jsp etc.),
so the crawler no longer kills the operator session.
Live AltoroJ authenticated seeded scan 136/3V session-dead ->
157/6V session-alive. Tests:
tests/test_wave52_destructive_ext.py.

Wave 51: JS-sink noise cut. Vendored third-party code
(source-map-reconstructed `node_modules`, swagger-ui bundles)
no longer emits first-party sink/dangerous-pattern findings
(library-version and source-map checks still run);
`Function("return this")` constant idiom, comment-only lines,
`location = null`, and constant `window.open(url, ...)` no
longer flag. Live AltoroJ authorized rerun 144 findings/7
VERIFIED -> 110/7, javascript category 36 -> 6 (real
status_check eval/innerHTML retained). Tests:
tests/test_wave51_js_sink_noise.py.

Wave 50: form-login auth-bypass differential + session capture
in auth_flow. `_check_login_sqli` now speaks both JSON token
APIs and classic form logins (uid/passw fields, redirect +
session cookie) via `_login_full`; oracle is a captured session,
true/false/baseline controls, and a proven-bypass session is
handed to downstream authenticated lanes (`auth_cookie`/
`auth_token`, empty slots only, value never in metadata).
`_auth_payload` maps uid-style identity fields. Fixture-proven
(concatenated-query form login VERIFIED + session captured,
parameterized twin clean); live AltoroJ authorized rerun
144 findings/7 VERIFIED (wave48 133/7V, JS-sink noise up,
authenticated surface still unproven live -- no documented demo
account, session establishment blocked). v6.5.0 cut below.
Tests: tests/test_wave50_form_login_session.py.

## 6.5.0 — 2027-01-01

Waves 45-49 since 6.4.0: deeper authorized conversion, less
noise, and harder cleanup. Juice Shop cross-owner object
mutation and review-edit proofs plus encoded-media and
listed-file follow-through took the live authorized fresh-DB
run from 37/118 to 40/118 challenges (604 findings/51
VERIFIED -> 618/63), and forwarding-header stored-reflection
and SVG script-upload proofs were added. Disposable-object
cleanup now uses bounded alternatives with read-back
verification and a residue ledger, a repeat-run variance
guard checks finding/VERIFIED stability across fresh-DB
reruns, scan output defaults to `webripper_output/` (never
cwd), and the auth-form SQLi authorized-gate skip logs
instead of reading as tested-clean. Base-path scope
containment cut the live authorized AltoroJ run from 201
findings/7 VERIFIED to 133/7 (Tomcat examples/manager noise
gone, wall 229s -> 89s) with a new CRITICAL LFI VERIFIED and
a DOM open-redirect finding, and PyGoat manager seeded
authorized is back to 4/4 lab classes with both SQLi
parameters VERIFIED (91 unique/11 VERIFIED). Catalog
unchanged at 2862; all 29 specialist lanes remain D4.

Honest limits: the live numbers are local, authorized,
fresh-DB runs against known-vulnerable targets -- they show
conversion on those targets, not coverage of arbitrary
apps. The Wave 46 Juice proofs have no live rerun yet
(pending explicit approval), so their challenge conversion
is unmeasured and not counted above, and the remaining
Juice challenges surveyed sit at a constraint ceiling
(specific-user/mass/destructive/exact-value/checkout shapes
not chased). The Altoro authenticated lane was stopped by
the safety classifier and not completed; only the depth
numbers above are claimed. PyGoat is 4/4 only when seeded
with --authorized (3/4 without it, by design of the Wave 10
gate). Scope-path containment applies to single-segment
directory targets only, entry-point and deep seed paths keep
origin scope, and `--no-scope-path` opts out -- a target
that is really broader than its mount would have
out-of-mount surface dropped. Cleanup alternatives are
bounded: what cannot be removed or read back is ledgered
as residue, never claimed cleaned. The variance guard was
measured on two targets on a shared host, where wall-time
spread tracked host load, not scanner work.

Wave 49: PyGoat password-param SQLi restored (below). Altoro
authenticated lane stopped by safety classifier, not completed.

Wave 49 lane B (PyGoat password param): auth-form SQLi bypass
differential is now owned by the identity field's target (sibling
registry in `_run_tests`, same rule as the assignment probe); a lone
sibling still drives it and then falls through to its own generic
probes. Previously whichever sibling claimed the per-form dedupe
first returned on auth success, so a password target winning the
race emitted the username finding and never error-probed password
(username duplicated raw instead). Live PyGoat manager seeded
authorized: SQLi username (auth-bypass) + password (error-based)
both VERIFIED, 91 uniq/11 VERIFIED (wave48 90/10), 4/4 classes.
Tests: tests/test_wave49_pygoat_password_param.py.

Wave 48 (Altoro depth): base-path scope containment
(`app/scope_path.py`, `--no-scope-path` opt-out) -- a
single-segment directory target (`http://host/app/`) scopes
synthesized probes (scenarios, well-known, GraphQL/LLM guesses,
templates) to rebased in-mount URLs and drops discovered
crawl/endpoint/route surface outside the mount; entry-point and
deep seed paths keep origin scope. Shallow webapp-relative LFI
payload (`../WEB-INF/web.xml`), DOM open-redirect taint check
(sink + URL source + parameter tie), JS sink findings deduped to
one per (title, file) with occurrence counts. Live AltoroJ
authorized: 201/7V -> 133/7V (Tomcat examples/manager noise gone,
new CRITICAL LFI VERIFIED + DOM redirect, wall 229s -> 89s).
Tests: tests/test_wave48_scope_path.py. PyGoat manager seeded
with --authorized: 4/4 lab classes VERIFIED again (SQLi back;
wave47 3/4 was the omitted flag), 90 uniq/10 VERIFIED.

Wave 47: scan output defaults to `webripper_output/` (never cwd;
write-site guards, gitignore, tracked residue removed) and
auth-form SQLi authorized-gate skip now logs instead of reading
as tested-clean. Live: WebGoat 195/33V, VulnerableApp 331/40V,
VAmPI 49/15V, AltoroJ 201/7V held; PyGoat 3/4 classes without
--authorized (by design, wave10 gate). Tests:
tests/test_wave47_output_residue.py,
tests/test_wave47_pygoat_sqli_gate.py.

Wave 46 lane A2 (Juice generic-safe): forwarding-header stored
reflection proof (disposable own login carrying script markup in
client-IP headers, control/read-back on identity endpoints, clean
re-login cleanup) and SVG script-upload proof (script canary,
VERIFIED only when served back as active content). Remaining
Juice challenges surveyed to the constraint ceiling
(specific-user/mass/destructive/exact-value/checkout shapes not
chased). Live rerun pending explicit approval; conversion
unmeasured. Tests: tests/test_wave46_juice_generic.py.

Wave 46 (variance lane): repeat-run variance guard
(`python -m benchmarks.variance`, docs/BENCHMARK_VARIANCE.md)
comparing findings/VERIFIED/wall spread and normalized
finding-identity stability across fresh-DB reruns; any
VERIFIED identity present in some but not all runs trips it.
Measured on a774ae1: WebGoat authorized x2 = 194/32 both
runs, VulnerableApp cold x2 (+1 confirmation) = 330/40 every
run, zero unstable identities; wall spread (VulnerableApp
66-335s) tracked shared-host load, not scanner work.
Tests: tests/test_benchmark_variance.py.

Wave 46 (residue audit): Wave 45's owned-object and
review-edit cleanups now use the Wave 44 bounded alternatives
(delete owner/manufactured-admin, update-to-inert, soft-delete)
with read-back verification, so a denied or fake delete no
longer leaves canary content behind unattempted; canary-review
cleanup (edit + like-repeat) inerts via owner PATCH when delete
fails and ledgers even when the proof is silent; created
objects/probe accounts whose id or proof cannot be read back
are ledgered (`created_id_unknown`) or cleaned instead of
silently abandoned. No live rerun in this lane. Tests:
tests/test_wave46_residue_audit.py.

Wave 45 (Juice challenge conversion): cross-owner object
mutation (address/feedback update+delete, card correctly
denied) and review-edit ownership proofs on disposable
canaries with cleanup/residue ledger; encoded media-path
follow-through with nested password-hash exposure counted
(values redacted, never used); listed-file follow-through
cap raised with signature-file ranking and one-level
subdirectory downloads. Live Juice Shop authorized (fresh
DB): 37/118 -> 40/118 challenges, 604 findings/51 VERIFIED
-> 618/63. Tests: tests/test_wave45_juice_challenges.py.

## 6.4.0 — 2027-01-01

Waves 41-44 since 6.3.0: the live-proof era. Counterfactual
auto-discovery now models fieldless JS-derived surfaces and
funds its decisive cells inside the default budget (priced
reservation before identity manufacture, recipe reuse, write
cells ahead of collection/lifecycle, adaptive cap to the
`--counterfactual-budget-ceiling`), executes ahead of the
stateful assignment lanes with identity-affinity assignment,
and cleans disposable objects through bounded alternatives
with a residue ledger. Authorized live reruns on local
targets: Juice Shop 27/118 -> 37/118 challenges (Waves 43-44
challenge classes), VAmPI counterfactual confirmed, WebGoat
lesson cell funded at the default budget. Catalog unchanged
at 2862; all 29 specialist lanes remain D4.

Honest limits: the live numbers are local, authorized,
fresh-DB runs against known-vulnerable targets -- they show
conversion on those targets, not coverage of arbitrary
apps. Counterfactual cells still abstain where the target
gives no decisive answer (WebGoat neighbour probes HTTP 500,
Juice Feedbacks captcha-shaped create), an abstention is
inconclusive, never a clean verdict, and cleanup alternatives
are bounded: what cannot be removed stays in the residue
ledger rather than being claimed cleaned. Public-by-design
resources are guarded against false private-leak claims, and
VERIFIED still requires the twin-calibrated canary proof
behind its execution rails.

Wave 44 (Juice challenges + residue + counterfactual order):
basket reassignment probe, profile CSRF, review-like race,
and CSAF + log-dir follow-through (live Juice Shop authorized
34/118 -> 37/118 challenges); bounded cleanup alternatives
for disposable objects (delete as owner or manufactured
admin, update-to-inert, soft-delete) with a residue ledger
recording whatever could not be removed; the executing
counterfactual lane now runs before the stateful assignment
lanes, and assignment lanes keep identity affinity so
manufactured identities are not crossed between lanes.
Tests: tests/test_wave44_juice_challenges.py,
tests/test_wave44_residue.py, tests/test_wave44_cf_order.py.

Wave 43 (Juice challenges + counterfactual funding):
targeted SQLi login, basket manipulation, captcha burst +
rating boundary, registration validation, and catalog-create
stored XSS (live Juice Shop authorized 27/118 -> 34/118
challenges); the Cards lifecycle cell is funded at the same
cap (truthful write price 7, guard-probe reuse, funded-cell
reserves -- live Juice fresh DB: budget 58, sent 58, 8/8
cells refuted incl. Cards lifecycle, 589 findings /
34 VERIFIED); a WebGoat own-id item diagnostic proves
tracker-conflict 500s and abstains without burning the
neighbour-probe cap. Tests:
tests/test_wave43_juice_challenges.py,
tests/test_wave43_webgoat_cf.py.

Wave 42 fix lane (integration regressions): synthesized
fieldless-create payloads now carry the descriptive item-param
field as the client-chosen id plus a secret canary candidate
(live VAmPI create had 400'd on the missing required
`book_title`/`secret` shape and counterfactual proof was lost;
a synthesized secret name does not count as declared-private
evidence for the public-resource guard, and versioned account
collections such as `/users/v1` no longer model as owned-object
resources). The lesson-profile cell prices the seeded route's
worst case (priming + lesson login + bounded neighbour search +
controls) instead of the identity-swap tree expectation, form
identity manufacture prices first-identity discovery + recipe
reuse, and manufacture allowance enforcement covers auth-page
GETs, so the decisive lesson cell is genuinely funded at the
default budget instead of starving at 24/24. Live VAmPI
authorized (fresh DB): counterfactual confirmed again, 17
requests, 48 findings / 14 VERIFIED. Live WebGoat authorized
(fresh HOME): lesson cell funded at 33, cap scaled 24 -> 44,
manufacture spent exactly its allowance (owner 8/8, stranger
3/3), seeded search ran its full 16-probe cap and abstained
inconclusive on the search cap (all neighbour probes HTTP 500),
not on budget; 194 findings / 32 VERIFIED held. Tests:
tests/test_wave42_cf_fix.py.

Wave 42 (Juice counterfactual write cells + Feedbacks FP guard):
anonymous-readability public-resource guard abstains on
public-by-design resources (no declared-private signal) instead of
confirming a private-object leak; write-operation cells are
prioritised within the default 24-request budget via primary-object
reuse and allocation ahead of lifecycle/collection, and the auto
lane no longer runs the request-hungry multi-op engine except where
its exact-REST client-id delete can rollback-recreate (operator
specs still run it generally). Twin fixtures public vs private in
tests/test_wave42_juice_cf.py. Live Juice Shop authorized
(fresh DB, default 24 budget): 27/118 challenges held, Addresss
read refuted and stranger+anon delete write cells refuted at
23/24 requests (Wave 41: write cells abstained); wide run
(budget 96, 7 resources): Addresss+Cards read/write/lifecycle/
collection all refuted, Products public-resource guard abstained
live with no false positive, Feedbacks manufacture abstains
(HTTP 500, captcha-shaped create) before the guard.

Wave 42 (counterfactual budget economy): experiment cells are
priced and reserved before identity manufacture, manufacture
reuses the learned session recipe (encoding, credential shape,
hidden-field reuse, register-issued token) with retries priced
against the reserve, write cells fund ahead of collection/
lifecycle and later decisive reads are never starved, and the
default base budget scales to the priced modelled universe up to
the new `--counterfactual-budget-ceiling` (96) when the decisive
bundle (mandatory cells + one prioritised write cell per resource)
cannot fit the base -- a universe whose decisive bundle fits the
default 24 stays at 24, with collection/lifecycle as leftovers;
an operator-set `--counterfactual-budget` stays a hard cap.
Fixes the Wave 41 WebGoat shape (whole budget burned
manufacturing identities) and Juice write-cell abstention beside
many modelled resources.

Wave 42 (WebGoat XXE variance): content-fetch retry, orphan entry
recovery, and prime/POST retry in the XXE lesson checks.

Wave 41 (live-proof era): counterfactual auto-discovery now models
fieldless JS-derived surfaces -- account-collection create beside a
login is registration by shape, complete create/read/delete resources
without body fields get synthesized canary-carrier candidates, and
missing REST create/read siblings are inferred as labelled
hypotheses. Twin calibration still abstains on a wrong guess.
Live reruns (local): Juice Shop authorized 27/118 challenges,
34 VERIFIED, counterfactual Addresss calibrated/refuted;
VAmPI cold authorized 13 VERIFIED incl. counterfactual confirmed;
WebGoat authorized 30 VERIFIED (27 lesson); VulnerableApp cold
145/145 GT endpoints, 40 VERIFIED, 0 secure-variant VERIFIED/LIKELY.

## 6.3.0 — 2027-01-01

Waves 28-40 since 6.2.0. Thirteen more D4 lanes
(detection_soc, cloud, supply_chain, container_k8s,
network_ad, privacy, web3, database, iac, binary_malware,
backup_resilience, ai_llm_mcp, counterfactual --
seventeenth through twenty-ninth), completing the D4
programme: all 29 specialist lanes are D4, each with own
offline corpus discovery, own intel, snapshot differential
proof and 104 planted GT cases. Catalog 2238 -> 2862,
planted GT 1950 -> 3016/3016, 0 clean/trap FP.

Honest limits: the D4 lanes are corpus-seeded offline
discovery over provided snapshots/aggregates -- aggregates
are never VERIFIED and the POSSIBLE ceiling holds; they do
no live collection, capture, calling or probing beyond
each lane's pre-existing authorized live checks, and
entities absent from supplied snapshots are invisible.
Counterfactual discovery/differential send no probes and
contact no target; VERIFIED remains reserved for the live
twin-calibrated canary proof behind its execution rails.

- Wave 40 (2027-01-01): Twenty-ninth and final D4 lane:
  counterfactual GT 15 -> 104 (offline corpus discovery
  over experiment/authorization-test snapshots + activity
  aggregates in app/counterfactual_diff.py -- experiment/
  identity/session graph with the real spec parser + pricer
  run per nested export: twin/negative control disabled,
  canary absent, rollback disabled, budget caps off,
  approval off, allowlist off, anonymous/stranger
  identities missing, write/delete without rollback
  reserve, residue cleanup off, pricing/baseline absent,
  stale experiments, identity sprawl, dangerous operation
  kinds, audit/kill-switch off and config indicators in
  prod, session/secret fingerprints shared across
  experiments or prod/non-prod, policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-active
  experiments, duplicate identities, stale/silent critical
  experiments, unknown-experiment and privileged-operation
  activity aggregates -- privileged-action/dangerous-
  operation/known-source intel, snapshot differential;
  bundle keys in the spec or --counterfactual-corpus files
  route additively, corpus-only bundles never trigger
  auto-discovery/manufacture, live canary proof path
  untouched; discovery corpus-seeded offline, aggregates
  are provided data and never VERIFIED, POSSIBLE ceiling
  holds, session/secret fingerprints hashed only, no
  target or network contact and no probes). Catalog
  2814 -> 2862 (counterfactual +48), GT 2927 ->
  3016/3016, 0 clean/trap FP. All 29 specialist lanes
  are now D4.

- Wave 39 (2027-01-01): Twenty-eighth D4 lane:
  ai_llm_mcp GT 27 -> 104 (offline corpus discovery
  over agent/model/MCP/RAG/guardrail deployment
  snapshots + activity aggregates in
  app/ai_llm_mcp_diff.py -- deployment/tool/credential
  graph with the real base analyzer run per export:
  guardrails/moderation/injection-defense off, auth
  off, auto-approve, tool allowlist off, tenant
  isolation off, raw prompt logging, training on user
  data, rate/token budgets off, trust_remote_code/
  pickle loading, stale model/prompt versions,
  privileged-tool sprawl, dangerous tools, unpinned
  MCP launchers, plaintext remote MCP, weak retention
  and config indicators in prod, secret/tool-policy
  fingerprints shared across deployments or prod/
  non-prod, policy drift outliers, ownerless/
  terminated-owner/decommissioned-but-active
  deployments, duplicate identities, stale/silent
  critical deployments, unknown-agent and privileged
  tool-call activity aggregates -- privileged-action/
  dangerous-tool/known-source intel, snapshot
  differential; discovery corpus-seeded offline,
  aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, secret/tool-policy
  fingerprints hashed only, no LLM, MCP or network
  contact). Catalog 2766 -> 2814 (ai_llm_mcp +48),
  GT 2850 -> 2927/2927, 0 clean/trap FP.

- Wave 38 (2027-01-01): Twenty-seventh D4 lane:
  backup_resilience GT 26 -> 104 (offline corpus discovery
  over backup/vault/repository/job snapshots +
  backup/restore/delete activity aggregates in
  app/backup_diff.py -- backup/credential graph with the
  real base analyzer run per export: encryption
  disabled/weak, key colocation, immutability/WORM/
  Object-Lock weakness, public exposure, unrestricted
  sharing, isolation/3-2-1/air-gap and replication gaps,
  weak retention, versioning/MFA-delete off, restore
  testing unverified, stale/failed backups, cleartext
  transport, overprivileged delete authority,
  integrity/alerting off and config indicators in prod,
  credential fingerprints shared across backups or
  prod/non-prod, policy drift outliers, ownerless/
  terminated-owner/decommissioned-but-active backups,
  duplicate identities, stale/silent critical backups,
  unknown and privileged activity aggregates --
  privileged-action/known-source intel, snapshot
  differential; discovery corpus-seeded offline,
  aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, credential fingerprints hashed
  only, no backup, restore, delete or network contact).
  Catalog 2718 -> 2766 (backup_resilience +48), GT 2772 ->
  2850/2850, 0 clean/trap FP.

- Wave 37 (2027-01-01): Twenty-sixth D4 lane:
  binary_malware GT 31 -> 104 (offline corpus discovery
  over binary/sample/artifact snapshots + analysis
  aggregates in app/binary_malware_diff.py -- sample/signer
  graph with the real base analyzer run per export:
  unsigned/expired/revoked/weak-algorithm signing,
  unreviewed packer/entropy, injection/credential/
  downloader-exec/crypto import-table risk, RWX sections,
  overlay anomalies, debug/PDB leakage, ASLR/DEP/CFG
  absent, timestamp anomalies and analysis indicators in
  prod, signer/cert/hash fingerprints shared across
  samples or prod/non-prod, policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-active
  samples, duplicate identities, stale/silent critical
  samples, unknown and privileged activity aggregates --
  privileged-action/import-risk/packer/known-source intel,
  snapshot differential; discovery corpus-seeded offline,
  aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, signer fingerprints hashed
  only, no execution, detonation or network contact).
  Catalog 2670 -> 2718 (binary_malware +48), GT 2699 ->
  2772/2772, 0 clean/trap FP.

- Wave 36 (2027-01-01): Twenty-fifth D4 lane: iac GT
  16 -> 104 (offline corpus discovery over stack
  snapshots + activity aggregates in app/iac_diff.py --
  stack/secret graph with the real base analyzer run
  per export: public/unencrypted/unlocked state,
  hardcoded-secret, unpinned module/provider, approval/
  plan-review/policy/drift/auto-apply/destroy-protection/
  sensitive-output/insecure-default/long-lived-backend-
  credential/config indicators in prod, secret
  fingerprints shared across stacks or prod/non-prod,
  policy drift outliers, ownerless/terminated-owner/
  decommissioned-but-active stacks, duplicate identities,
  stale/silent critical stacks, unknown and privileged
  activity aggregates -- privileged-action/unpinned-
  source/known-source intel, snapshot differential;
  discovery corpus-seeded offline, aggregates are
  provided data and never VERIFIED, POSSIBLE ceiling
  holds, secret fingerprints hashed only, no backend,
  registry or cloud contact).
  Catalog 2622 -> 2670 (iac +48), GT 2611 ->
  2699/2699, 0 clean/trap FP.

- Wave 35 (2027-01-01): Twenty-fourth D4 lane: database GT
  22 -> 104 (offline corpus discovery over database
  snapshots + activity aggregates in app/database_diff.py --
  instance/credential graph with the real base analyzer run
  per export: public/auth-disabled/default-credential/TLS/
  encryption/audit/backup/restore/RLS-masking/app-superuser/
  public-grant/dangerous-feature/EOL/admin-UI/config
  indicators in prod, credential fingerprints shared across
  databases or prod/non-prod, policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-active
  databases, duplicate identities, stale/silent critical
  databases, unknown and privileged activity aggregates --
  privileged-action/dangerous-feature/known-source intel,
  snapshot differential; discovery corpus-seeded offline,
  aggregates are provided data and never VERIFIED, POSSIBLE
  ceiling holds, credential fingerprints hashed only, never
  connects to a database).
  Catalog 2574 -> 2622 (database +48), GT 2529 ->
  2611/2611, 0 clean/trap FP.

- Wave 34 (2027-01-01): Twenty-third D4 lane: web3 GT
  21 -> 104 (offline corpus discovery over contract/
  deployment snapshots + contract-activity aggregates in
  app/web3_diff.py -- contract/admin/key graph with the real
  base analyzer run per export: unprotected upgrade and
  pause/mint/privileged functions, single-EOA admin, weak
  multisig threshold, absent/short timelock, stale/spot
  oracle, proxy-admin/logic-owner overlap, unverified/
  unaudited implementation, exposed/test key material, open
  or privileged-API RPC, weak key custody, weak governance
  quorum, unprotected initializer, absent pause mechanism,
  contract-vulnerability, signature-auth and DeFi-economic
  indicators in prod contracts, silent or stale-reviewed
  critical contracts, admin-key fingerprints shared across
  contracts or prod/non-prod, posture-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-active
  contracts, duplicate identities, unknown-contract and
  privileged-action activity aggregates -- privileged-
  action/weak-custody/spot-oracle/known-source intel,
  snapshot differential; discovery corpus-seeded offline,
  aggregates are provided data and never VERIFIED, POSSIBLE
  ceiling holds, key material redacted/hashed only and never
  shown, no chain/node/RPC/wallet contact).
  Catalog 2526 -> 2574 (web3 +48), GT 2446 ->
  2529/2529, 0 clean/trap FP.

- Wave 33 (2027-01-01): Twenty-second D4 lane: privacy GT
  22 -> 104 (offline corpus discovery over processing-system
  snapshots + data-activity aggregates in
  app/privacy_diff.py -- system/subject/policy graph with
  the real base analyzer run per export: consent
  default/auto-granted, pre-consent and post-reject/
  withdrawal tracking, GPC not honoured, consent dark
  patterns, indefinite/excessive retention, absent
  deletion/DSR mechanisms, sale/share without opt-out,
  sensitive/children's data without limit-use/parental
  consent, biometric/emotion/inferred-sensitive
  processing, session replay/fingerprinting, tracker
  sprawl/ungated SDKs, international transfer without
  safeguard, personal-data egress/bulk-dataset,
  re-identification, overdue DSAR and precise-geolocation/
  advertising-ID indicators in prod systems, silent or
  stale-reviewed critical systems, subject-identifier
  fingerprints shared across systems or prod/non-prod,
  posture-policy drift outliers, ownerless/terminated-
  owner/decommissioned-but-active systems, duplicate
  identities, unknown-system and sensitive-export activity
  aggregates -- sensitive-category/children's/sensitive-
  export/known-source intel, snapshot differential;
  discovery corpus-seeded offline, aggregates are provided
  data and never VERIFIED, POSSIBLE ceiling holds, raw
  personal data masked only and never shown, no
  consent-flow crawl or third-party contact).
  Catalog 2478 -> 2526 (privacy +48), GT 2364 ->
  2446/2446, 0 clean/trap FP.

- Wave 32 (2027-01-01): Twenty-first D4 lane: network_ad GT
  24 -> 104 (offline corpus discovery over directory/domain/DC
  snapshots + auth/directory-event aggregates in
  app/network_ad_diff.py -- domain/forest/credential/policy
  graph with the real base analyzer run per export: SMB
  signing/encryption, LDAP signing/channel binding and audit
  logging off, anonymous LDAP bind, short audit retention,
  weak password policy and privileged-group sprawl in prod
  domains, Kerberos-RC4/DES/unconstrained-delegation/AS-REP-
  roastable/Kerberoastable-SPN/stale-privileged/DCSync-shadow-
  credential/ADCS-ESC/tiering-attack-path/DNS-zone-transfer-
  unsigned/NTLMv1-LLMNR-NBT-NS indicators in prod domains,
  silent or stale-reviewed critical domains, credential
  fingerprints shared across domains or prod/non-prod,
  posture-policy drift outliers, ownerless/terminated-owner/
  decommissioned-but-active domains, duplicate identities,
  unknown-domain and privileged-auth activity aggregates --
  weak-Kerberos/delegation/roastable/DCSync/ADCS-ESC/legacy-
  auth/privileged-action/known-source intel, snapshot
  differential; discovery corpus-seeded offline, aggregates
  are provided data and never VERIFIED, POSSIBLE ceiling
  holds, no directory calls, binds or credentials).
  Catalog 2430 -> 2478 (network_ad +48), GT 2284 ->
  2364/2364, 0 clean/trap FP.

- Wave 31 (2027-01-01): Twentieth D4 lane: container_k8s GT
  22 -> 104 (offline corpus discovery over cluster/workload/
  image/registry snapshots + admission/deploy/pull aggregates
  in app/container_diff.py -- workload/namespace/credential/
  policy graph with the real base analyzer run per export:
  image signature verification, admission policy, Pod Security
  enforcement, NetworkPolicy default-deny, runtime monitoring,
  registry scanning and audit logging off, short audit
  retention, stale service-account tokens and namespace sprawl
  in prod workloads, unpinned-image/privileged-container/
  root-user/host-namespace/EOL-base-image/vulnerable-image
  indicators in prod workloads, silent or stale-reviewed
  critical workloads, image-pull-secret fingerprints shared
  across namespaces or prod/non-prod, admission-policy
  fingerprints shared across workloads, posture-policy drift
  outliers, ownerless/terminated-owner/decommissioned-but-
  running workloads, duplicate identities, unknown-workload
  and privileged-deploy activity aggregates -- floating-tag/
  public-registry/dangerous-capability/EOL-base-image/
  privileged-deploy/known-workload intel, snapshot
  differential; discovery corpus-seeded offline, aggregates
  are provided data and never VERIFIED, POSSIBLE ceiling
  holds, no cluster/registry calls or credentials).
  Catalog 2382 -> 2430 (container_k8s +48), GT 2202 ->
  2284/2284, 0 clean/trap FP.

- Wave 30 (2027-01-01): Nineteenth D4 lane: supply_chain GT
  17 -> 104 (offline corpus discovery over package/registry/
  build-artifact/SBOM snapshots + download/install/publish
  aggregates in app/supply_diff.py -- package/signing/policy
  graph with the real base analyzer run per export: attestation,
  signature, hash integrity, namespace isolation, trusted
  publishing, install-script policy and SBOM generation off,
  short provenance retention, stale signing credentials and
  publisher sprawl in prod packages, unpinned-version/
  dependency-confusion/weak-integrity/install-script/
  vulnerable-component indicators in prod packages,
  end-of-support and silent or stale-reviewed critical
  packages, signing fingerprints shared across packages or
  prod/non-prod, build-policy fingerprints shared across
  packages, posture-policy drift outliers, ownerless/
  terminated-owner/decommissioned-but-enabled packages,
  duplicate identities, unknown-package and privileged-publish
  activity aggregates -- floating-version/public-registry/
  weak-hash/install-script/privileged-publish/known-package
  intel, snapshot differential; discovery corpus-seeded
  offline, aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, no registry calls or credentials).
  Catalog 2334 -> 2382 (supply_chain +48), GT 2115 ->
  2202/2202, 0 clean/trap FP.

- Wave 29 (2027-01-01): Eighteenth D4 lane: cloud GT
  15 -> 104 (offline corpus discovery over cloud account/tenant
  snapshots + activity/audit aggregates in app/cloud_diff.py --
  account/credential/policy graph with the real base analyzer run
  per export: audit logging, threat detection, account
  public-access block, encryption by default, MFA enforcement,
  key rotation and config recording off, short log retention,
  stale credentials and admin sprawl in prod accounts,
  public-exposure/wildcard-admin/external-access/weak-
  encryption/metadata-service indicators in prod accounts,
  end-of-life runtimes and silent or stale-reviewed critical
  accounts, credential fingerprints shared across accounts or
  prod/non-prod, policy fingerprints shared across accounts,
  posture-policy drift outliers, ownerless/terminated-owner/
  decommissioned-but-enabled accounts, duplicate identities,
  unknown-account and privileged-action activity aggregates --
  public-exposure/privileged-action/external-access/EOL-runtime/
  weak-encryption/known-account intel, snapshot differential;
  discovery corpus-seeded offline, aggregates are provided data
  and never VERIFIED, POSSIBLE ceiling holds, no live cloud
  calls or credentials).
  Catalog 2286 -> 2334 (cloud +48), GT 2026 ->
  2115/2115, 0 clean/trap FP.

- Wave 28 (2027-01-01): Seventeenth D4 lane: detection_soc GT
  28 -> 104 (offline corpus discovery over detection rule/sensor
  snapshots + alert aggregates in app/detection_diff.py --
  system/credential/rule graph with the real base analyzer run
  per export: detection engine, alert routing, heartbeat
  monitoring, tamper protection, telemetry ingestion,
  correlation and rule-testing/CI off, short retention, high
  ingest lag and high drop rate in prod systems, overly-broad-
  rule/disabled-critical-coverage/high-false-positive/auto-
  close/overbroad-suppression indicators in prod systems,
  end-of-life sensors and silent or stale-reviewed critical
  systems, credential fingerprints shared across systems or
  prod/non-prod, rule fingerprints shared across systems,
  detection-policy drift outliers, ownerless/terminated-owner/
  decommissioned-but-enabled systems, duplicate identities,
  unknown-system and critical-unactioned alert aggregates --
  known-system/sensor intel, snapshot differential; discovery
  corpus-seeded offline, aggregates are provided data and
  never VERIFIED, POSSIBLE ceiling holds, no live SIEM/SOAR/
  EDR collection).
  Catalog 2238 -> 2286 (detection_soc +48), GT 1950 ->
  2026/2026, 0 clean/trap FP.

## 6.2.0 — 2027-01-01

Waves 21-27 since 6.1.0. Seven more D4 lanes (saas_posture, voip_uc,
iot_ot, network_infra, crypto_tls, wireless, forensics -- tenth
through sixteenth), catalog 1909 -> 2238, planted GT 1438 ->
1950/1950, 0 clean/trap FP. Template corpus 154 -> 192 original
checks, and all 25 CVE templates now version-accounted (range /
disclosure / unobservable modes; patched versions suppressed, no
observable version caps at POSSIBLE). Intel feeds fixed (HackerOne
hacktivity GraphQL + official Nuclei template archive; the old feed
repo 404'd) and refreshed: KEV 1,883, EPSS 10,000, Nuclei templates
11,835 -> 14,941, total records 40,389 -> 44,825, `intel verify
--deep` clean. Stateful cart differential landed: live Juice Shop
authorized business-logic findings 0 -> 3 VERIFIED (negative, zero
and fractional quantity persisted).

Honest limits: the D4 lanes are corpus-seeded offline discovery over
provided snapshots/aggregates -- aggregates are never VERIFIED and
the POSSIBLE ceiling holds; they do no live collection, capture,
calling or probing. Templates are presence/version checks only, and
no affected range was invented where the vendor scheme could not
support one. The HackerOne feed still read-times-out from this VM's
egress, so H1 counts are unchanged (15,219) via offline fallback.
Live Juice huge-quantity and client price/total tamper were blocked
or ignored on every variant tried and stay silent -- fixture-proven
only, no live claim.

- Wave 27 (2027-01-01): Sixteenth D4 lane: forensics GT 28 -> 104
  (offline corpus discovery over evidence-source snapshots +
  event aggregates in app/forensics_diff.py -- source/credential/
  indicator graph with the real base analyzer run per export:
  audit logging, central forwarding, integrity chaining,
  evidence encryption, tamper protection and process/command-
  line/script-block logging off, short retention and large
  clock skew in prod sources, log-cleared/auth-compromise/
  persistence/credential-access/artifact-tampering indicators
  in prod sources, end-of-life collectors and silent or stale-
  reviewed critical sources, credential fingerprints shared
  across sources or prod/non-prod, indicator fingerprints
  shared across sources, collection-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-enabled
  sources, duplicate identities, unknown-source and log-cleared
  event aggregates -- known-source/collector intel, snapshot
  differential; discovery corpus-seeded offline, aggregates are
  provided data and never VERIFIED, POSSIBLE ceiling holds, no
  memory/disk forensics or live collection).
  Catalog 2190 -> 2238 (forensics +48), GT 1874 -> 1950/1950,
  0 clean/trap FP.

- Wave 27 templates (2027-01-01): remaining nine CVE templates
  version-accounted (25/25 cve templates now declare a `version:`
  block; corpus still 192, 0 skips).  Range mode with vendor build
  bands for Citrix (build-number join), Exchange (CU build bands),
  Ivanti (R-trains), PAN-OS (per-release hotfix bands) and vCenter
  (U-trains, `8.0 Update 2d` == `8.0U2d`); new `inconclusive:` range
  for vendor-unevaluated trains (capped POSSIBLE, never suppressed
  as patched); new `disclosure` mode for nginx/Tomcat/WordPress
  version banners (any observed version confirms); new
  `unobservable` mode with a required documented reason for
  ServiceNow's named release families (always POSSIBLE, build
  string recorded verbatim).  Patched fixtures suppressed, no
  version stays POSSIBLE.  No range was invented where the vendor
  scheme could not support one.
- Wave 26 (2027-01-01): Fifteenth D4 lane: wireless GT 27 -> 104
  (offline corpus discovery over wireless system/AP snapshots +
  client-event aggregates in app/wireless_diff.py -- system/SSID/
  credential graph with the real base analyzer run per export:
  open/WEP/legacy-WPA-TKIP networks, WPS, PMF disabled, WPA3-
  transition downgrade, weak PSK, EAP without CA/server-name
  validation or with weak methods, default SSIDs, 802.11r PMKID
  exposure, OWE transition open leg, client isolation off,
  exposed controller management, rogue-AP detection off and
  end-of-life firmware in prod/critical systems, credential
  fingerprints shared across systems or prod/non-prod, policy
  drift outliers, evil-twin SSID candidates, ownerless/
  terminated-owner/decommissioned-but-enabled systems, duplicate
  identities, stale reviews, unknown-system and weak-association
  client events -- weak-EAP/default-SSID/known-system intel,
  snapshot differential; discovery corpus-seeded offline, client
  aggregates are provided data and never VERIFIED, POSSIBLE
  ceiling holds, passive only, no live capture or probing).
  Catalog 2142 -> 2190 (wireless +48), GT 1797 -> 1874/1874,
  0 clean/trap FP.
- Wave 26 templates (2027-01-01): version confirmation for CVE
  template fingerprints (app/templates/version.py, clean-room).
  Templates may declare a `version:` block -- extraction from a
  header, body regex capture, `<meta>` tag or JSON path, plus an
  affected range (`<`/`<=`/`>`/`>=`/`==`/`!=`, wildcards, `a - b`,
  AND clauses, `||` multi-branch OR groups) and `fixed-in`.
  Semver-ish compare (numeric segments, prerelease vs vendor
  hotfix/update markers, patch letters).  Runner grading: version in
  range confirms (VERIFIED with a passing negative control, LIKELY
  without one), version at/after fixed-in or outside the range is
  suppressed as patched with the reason recorded in
  `suppressed_matches` (never VERIFIED, no negative-control request
  spent), and no observable version caps at fingerprint-only
  POSSIBLE.  Templates without a version block grade exactly as
  before.  16 of 25 corpus `cve/` templates annotated; all 192
  templates still load with no skips.  Each annotated template is
  executed in tests against vulnerable-version, patched-version and
  no-version local fixtures.

- Wave 25 (2027-01-01): Fourteenth D4 lane: crypto_tls GT 26 -> 104
  (offline corpus discovery over TLS endpoint/certificate snapshots +
  handshake-event aggregates in app/crypto_diff.py -- endpoint/key
  graph with the real base posture/cert analyzers run per export:
  end-of-life protocol, weak cipher, no forward secrecy, cleartext
  HTTP, expired/self-signed/weak-signature/weak-key/SAN-mismatch/
  broad-wildcard/weak-CA/incomplete-chain certificates, compression,
  insecure renegotiation, weak DH/curve, missing HSTS/OCSP stapling
  in prod endpoints, expiring-soon critical certificates, key
  fingerprints shared across endpoints or prod/non-prod, TLS-policy
  drift outliers, ownerless/terminated-owner/decommissioned-but-
  enabled endpoints, duplicate identities, stale certificate
  reviews, unknown-endpoint and weak-negotiated handshake events --
  EOL-protocol/weak-cipher/weak-CA intel, snapshot differential;
  discovery corpus-seeded offline, handshake aggregates are provided
  data and never VERIFIED, POSSIBLE ceiling holds, no probing beyond
  the existing authorized live lane). Catalog 2094 -> 2142
  (crypto_tls +48), GT 1719 -> 1797/1797, 0 clean/trap FP.
- Wave 25 templates (2027-01-01): template corpus 154 -> 192 original
  checks (+38 clean-room templates derived from the refreshed intel
  class mix -- KEV product fingerprints, WordPress, CI/config exposure,
  unauthenticated devops/AI/BI panels, Keycloak/Hasura surfaces; own
  wording/matchers, negative controls, presence checks only, no
  third-party template text). Each new template is executed in tests
  against a local positive fixture, a catch-all soft-404 host and a
  plain-404 host.

- Wave 24 (2027-01-01): Thirteenth D4 lane: network_infra GT 32 -> 104
  (offline corpus discovery over network snapshots + flow-event
  aggregates in app/network_diff.py -- network/credential graph with
  the real base analyzer run per export: internet-exposed admin/data,
  any-any allow, unrestricted egress, cleartext-protocol,
  unauthenticated-service, segmentation-breach, prod/non-prod bridge,
  flat, management-plane-exposed, weak-SNMP, weak-VPN, broad-peering,
  sensitive-NAT-forward, firewall-disabled and default-deny-missing
  prod networks, end-of-life/stale firmware on critical networks,
  credential fingerprints shared across networks or prod/non-prod,
  egress-policy drift outliers, ownerless/terminated-owner/
  decommissioned-but-enabled networks, duplicate identities, stale
  access reviews, unknown-network and anonymous-admin flow events --
  EOL/default-community/known-network intel, snapshot differential;
  discovery corpus-seeded offline, flow aggregates are provided data
  and never VERIFIED, POSSIBLE ceiling holds, never scans or probes a
  network or device). Catalog 2047 -> 2094 (network_infra +47), GT
  1647 -> 1719/1719, 0 clean/trap FP.

- Wave 24 intel feeds (2027-01-01): fixed the HackerOne/Nuclei intel
  feeds, which pointed at a nonexistent `webripper/intel-feed`
  repository (404) and could never refresh. HackerOne now reads the
  public hacktivity GraphQL delta (unauthenticated, newest disclosed
  first, bundled `H1-<id>` form); Nuclei now downloads the official
  ProjectDiscovery nuclei-templates archive and parses it locally
  (BOM handling, header fallback for YAML the subset parser rejects,
  non-template YAML skipped, upstream-removed templates/canaries
  pruned only on a clean full-archive parse). Per-source fetch
  timeouts (20-90s) replace the flat 5s that timed out on multi-MB
  feeds, downloads are size-capped, empty payloads fall back instead
  of reporting success, `intel update` gained `--sources`/`--timeout`,
  and FTS deletes are batched (full-archive ingest was quadratic).
  EPSS now requests `limit=10000&sort=-epss` (the API caps limit at
  10,000 and defaults to CVE-ID order, so the old page was arbitrary
  low scores; stored min EPSS 0.00051 -> 0.21029) and prunes to the
  snapshot keep-set. Live refresh: KEV unchanged 1,883 (catalog
  2026.12.31), EPSS 10,000 dated 2026-12-31 (9,985 stale pruned),
  Nuclei 11,835 -> 14,941 templates (14,941 parsed, 0 parse failures,
  5 stale pruned), scenarios 1,362 -> 2,692, FTS-indexed records
  30,389 -> 34,825, total 40,389 -> 44,825, `intel verify --deep`
  clean. HackerOne still read-times-out from this VM's egress (also
  at 60s; cisa.gov/first.org/codeload.github.com work), so H1 counts
  are unchanged at 15,219 via offline fallback.
- Wave 23 (2027-01-01): Twelfth D4 lane: iot_ot GT 34 -> 104
  (offline corpus discovery over device snapshots + device-event
  aggregates in app/iot_diff.py -- device/credential graph with the
  real base analyzer run per export: internet-exposed, cleartext-
  management, default-credential, authentication-disabled, unsigned-
  update, cleartext-update, debug-interface, anonymous-MQTT,
  unauthenticated OT-protocol, unsegmented, UPnP port-mapping,
  weak-crypto, default-SNMP-community and unrestricted remote-access
  prod devices, writable safety registers and end-of-life/stale
  firmware on critical devices, credential fingerprints shared
  across devices or prod/non-prod, management-policy drift outliers,
  ownerless/terminated-owner/decommissioned-but-enabled devices,
  duplicate identities, stale access reviews, unknown-device and
  unauthenticated-control events -- EOL/default-community/known-
  device intel, snapshot differential; discovery corpus-seeded
  offline, event aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, never probes a device, broker or
  controller). Catalog 2001 -> 2047 (iot_ot +46), GT 1577 ->
  1647/1647, 0 clean/trap FP.
- Wave 23 intel refresh (2027-01-01): bundled intel refreshed via
  `intel update` from official feeds — CISA KEV 1,882 -> 1,883
  (catalog 2026.12.31, newest `dateAdded` 2026-12-31; snapshot
  `data/cisa_kev.json` resynced, no drift), FIRST EPSS 10,000
  scores dated 2026-12-31 (was 2026-12-30; 4 older-dated rows
  pruned), FTS-indexed records 30,388 -> 30,389, total records
  40,388 -> 40,389, `intel verify --deep` clean. HackerOne/Nuclei
  feeds timed out and fell back offline (counts unchanged:
  15,219 / 11,835). Docs/count parity updated to the new totals.

- Wave 22 (2027-01-01): Eleventh D4 lane: voip_uc GT 34 -> 104
  (offline corpus discovery over voice-system snapshots + call/CDR
  aggregates in app/voip_diff.py -- system/trunk/credential graph
  with the real base analyzer run per export: cleartext SIP, SRTP
  off, anonymous calling, open registrar, unrestricted
  international/premium/external-forwarding dialling in prod, trunk
  credential fingerprints shared across systems or prod/non-prod,
  emergency calling missing in prod or location stale in critical
  systems, recording unencrypted/access unrestricted, UC guest
  access unrestricted and meeting passcodes off in prod, SBC
  management exposed, rate limiting off, STIR/SHAKEN off, cleartext
  provisioning in prod, transport-policy drift outliers, ownerless/
  terminated-owner/decommissioned-but-enabled systems, duplicate
  identities, stale access reviews, unknown-system and
  anonymous-external call events -- premium-prefix/system-trunk
  intel, snapshot differential; discovery corpus-seeded offline,
  call aggregates are provided data and never VERIFIED, POSSIBLE
  ceiling holds, never registers, calls or probes live SIP).
  Catalog 1955 -> 2001 (voip +46), GT 1507 -> 1577/1577, 0 clean/trap FP.

- Wave 22 cart quantity/price variants (2027-01-01): stateful cart
  differential now probes fractional quantity (1.5), and where the
  update path rejects a value retries it via PATCH (verb-bound
  validation), as a string (type confusion), and via the add/create
  path; price/total tamper is probed even without an item price
  field and read back through the nested basket product price and
  basket total, with implied line total in evidence. Live Juice
  (fresh DB, disposable account): fractional quantity VERIFIED
  (2 -> 3 VERIFIED business-logic findings); huge quantity honestly
  blocked on every variant (int/string/array/object/overflow/
  duplicate-key, add+update, PATCH unrouted) and client price/total
  on the basket item ignored -- both stay silent, no false claim.
  Twin fixtures: juice-shape, PATCH/add/string bypass, total
  tamper, patched zero-FP.
- Wave 21 stateful cart differential (2027-01-01): templated
  cart/basket endpoints kept on explicit business-lane opt-in;
  authorized + disposable-session differential (negative/zero/
  huge quantity, price-field tamper when exposed) with valid +
  fake-item controls, follow-up-read persistence proof, restore
  and delete-own-item cleanup, checkout/order/payment refused.
  Live Juice authorized: business-logic findings 0 -> 2 VERIFIED
  (negative + zero quantity persisted; huge/price fixture-only).
- Wave 21 (2027-01-01): Tenth D4 lane: saas_posture GT 35 -> 104
  (offline corpus discovery over tenant snapshots + sharing/consent
  activity aggregates in app/saas_posture_diff.py -- tenant/app/
  credential graph with the real base analyzer run per export:
  anyone-link/external sharing, unrestricted guests, public invites
  and marketplace installs in prod tenants, broad-scope OAuth apps
  shared across tenants, unverified apps in prod, broad domain-wide
  delegation, app-credential fingerprints shared across tenants or
  prod/non-prod, consumer domains in critical allowlists, MFA/SSO
  enforcement off in prod/critical tenants, audit disabled or
  short-retained, DLP not enforced, retention absent (explicit
  fields only), admin sprawl in prod, sharing-policy drift
  outliers, ownerless/terminated-owner/archived-but-enabled
  tenants, duplicate identities, stale access reviews,
  unknown-tenant and guest external-share activity events --
  consumer-domain/broad-scope/system-tenant intel, snapshot
  differential; discovery corpus-seeded offline, activity
  aggregates are provided data and never VERIFIED, POSSIBLE
  ceiling holds, no live tenant collection).
  Catalog 1909 -> 1955 (saas +44, cart +2), GT 1438 -> 1507/1507, 0 clean/trap FP.

## 6.1.0 — 2027-01-01

Waves 15-20 since 6.0.0. Nine D4 lanes (api_security, identity_sso,
physical, host_endpoint, sast_whitebox, cicd_pipeline joining
osint_defense, mobile, email_security), catalog 1867 -> 1909 in
Wave 20 alone, GT 1438/1438 planted, 0 clean/trap FP. Juice Shop
authorized 22/118 -> 27/118 challenges (Wave 16-17 JWT/2FA/coupon/
upload/NoSQL proofs), WebGoat 28 lesson VERIFIED, counterfactual
write/delete-op auto-discovery from empty recon.

- Wave 20 differential-statistics core (2027-01-01): app/diff_stats.py
  -- deterministic seeded statistical differential (Cliff's delta,
  Mann-Whitney permutation p with Holm/Bonferroni/BH correction,
  bootstrap CI, unstable-control abstention, sequential stopping
  with alpha-spending, hard sample caps). Wired into SQLi and CMDi
  timing validators: stats can only support or downgrade/abstain,
  existing proof gates unchanged and still necessary; a single
  timing hiccup or noisy baseline no longer verifies.
- Wave 20 Juice business-logic (2027-01-01): live conversion
  diagnosed, not shipped -- templated cart endpoints are dropped
  upstream by discovery, SPA routes carry no extractable total, and
  basket reads have no server total field, so the Wave 19
  price/total differential cannot fire live. Authorized before-scan
  reproduced Wave 19 exactly (27/118, 32 VERIFIED, 0 business
  findings). Stateful cart differential designed; implementation
  stopped mid-lane, no code merged.

- Wave 20 (2027-01-01): Ninth D4 lane: cicd_pipeline GT 39 -> 104
  (offline corpus discovery over pipeline snapshots + run-event
  aggregates in app/cicd_pipeline_diff.py -- pipeline/runner/secret
  graph with the real base analyzer run per definition: dangerous
  triggers and script injection in prod/release pipelines,
  unpinned actions shared across pipelines, untrusted actions
  handed secrets in prod, secret fingerprints shared across
  pipelines or prod/non-prod, self-hosted runner pools shared
  prod/non-prod, wildcard/shared OIDC trust subjects,
  branch-protection/review/security-gate/signing gaps on
  prod/critical/release pipelines, token-permission drift
  outliers, ownerless public and terminated-owner pipelines,
  archived-but-enabled pipelines, duplicate identities, stale
  successful runs, PR-controlled cache keys, curl-pipe-shell and
  untrusted package indexes in prod/release pipelines,
  unknown-pipeline and fork-PR privileged run events --
  trusted-action-owner/hosted-runner/system-pipeline intel,
  snapshot differential; discovery corpus-seeded offline,
  run-event aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, no forge crawl).
  Catalog 1867 -> 1909, GT 1373 -> 1438/1438, 0 clean/trap FP.

- Wave 19 (2027-01-01): Eighth D4 lane: sast_whitebox GT 47 -> 104
  (offline corpus discovery over repository snapshots + scan-event
  aggregates in app/sast_whitebox_diff.py -- service/scan-coverage
  graph with the real taint engine run per repo: taint flows in
  internet-facing services, identical vulnerable files shared
  across services or prod/non-prod, hardcoded-secret fingerprints
  shared across repos, unsupported-language coverage gaps,
  shell-string/TLS-off findings in critical/internet services,
  SAST disabled or non-blocking on critical services,
  severity-gate drift outliers, broad/expired/unjustified
  suppressions, source-tree scan exclusions, absent security
  rulesets, ownerless/terminated-owner/archived-but-exposed
  services, duplicate identities, stale scans,
  unknown-repo/aged/suppressed-no-expiry scan events --
  supported/unsupported-language and security-ruleset intel,
  snapshot differential; discovery corpus-seeded offline,
  scan-event aggregates are provided data and never VERIFIED,
  POSSIBLE ceiling holds, no forge crawl).
  Catalog 1825 -> 1867, GT 1316 -> 1373/1373, 0 clean/trap FP.

- Wave 18 (2026-12-31): Seventh D4 lane: host_endpoint GT 47 -> 104
  (offline corpus discovery over fleet snapshots + auth-event
  aggregates in app/host_endpoint_diff.py -- device/policy/
  credential graph: critical hosts with absent/unhealthy EDR,
  unmanaged devices in sensitive segments, end-of-life OS still
  active, critical hosts missing KEV patches, local-admin
  credentials shared across hosts or prod/non-prod, dormant local
  admins, terminated-owner/ownerless critical hosts, duplicate
  device identities, policy-drift outliers, broad EDR exclusions,
  any/any firewall and internet-exposed remote access on critical
  hosts, cleartext management, disk-encryption/platform/
  credential-protection/audit gaps, writable privileged service
  paths, unknown-host/disabled-account/impossible-travel auth
  events -- EOL-OS/critical-role/cleartext-protocol intel,
  snapshot differential; discovery corpus-seeded offline,
  auth-event aggregates are provided data and never VERIFIED, no
  live host collection).
  Catalog 1783 -> 1825, GT 1259 -> 1316/1316, 0 clean/trap FP.

- Wave 17 webgoat-live (2026-12-31): SSRF, deserialization and
  path-traversal assignment classes converted live on WebGoat
  2023.8 (fresh DB per run). SSRF fetch forms are whitelisted
  (loopback rejected): proof now also tries page-named sibling
  resources for relative fetch values and page-named fetch URLs
  (fetch-verb context only), with benign/closed-port/nonexistent
  controls silent. Deserialization: the gadget class printed in
  the catalog page is parsed and a serialized object constructed
  generically (action-shaped String field, current java.time
  fields, printed UID plus small stale-UID variants); proof is a
  harmless sleep differential and/or oracle flip with garbage and
  echo controls fast/silent. Path traversal: multipart file forms
  are group-probed (file part name/id differential, text fields
  dual-sent under name and id, manual multipart so filename
  slashes are not quoted) across text-field, filename and
  zip-entry traversal variants; benign upload silent, variant
  flip is proof. Assignment budget fair-share raised
  (max(800, 6*targets+100)). Live authorized scan: 190 findings,
  28 VERIFIED, 25 lesson VERIFIED (Wave16: 184/22/19; +SSRF x2,
  +deserialization, +profile-upload, +profile-upload-fix,
  +remove-user-input, +zip-slip; one duplicate-param SQLi title
  on an already-proven assignment not re-emitted). Catalog
  unchanged 1743; GT unchanged 1209/1209 (assignment-proof shapes
  are not specialist check ids). Random-picture secret retrieval
  remains unconverted (image/OCR-shaped, no oracle flip).

- Wave 17 (2026-12-31): Sixth D4 lane: physical GT 54 -> 104
  (offline corpus discovery over facility snapshots + badge-event
  aggregates in app/physical_diff.py -- site/zone/door/controller
  graph: weak-credential and badge-only restricted doors,
  uncontrolled public-to-restricted paths, controllers in public
  zones or ownerless/unknown, controller credentials shared across
  sites or critical/non-critical, dormant/terminated/visitor/
  clearance-mismatched badges, single-controller blast radius,
  restricted doors without camera coverage or with alarms
  disabled, fail-open restricted doors, uncontrolled master keys,
  wildcard access levels, unknown-badge/impossible-travel badge
  events -- weak-credential/zone-classification intel, snapshot
  differential; discovery corpus-seeded offline, badge-event
  aggregates are provided data and never VERIFIED, no live
  controller/site checks).
  Catalog 1743 -> 1783 (with juice +3), GT 1209 -> 1259/1259, 0 clean/trap FP.
- Wave 16 counterfactual delete-op auto (2026-12-31): delete
  operations are auto-discovered from empty recon in exact-REST,
  action-suffix/prefix and body-id shapes across OpenAPI, shell JS
  (fetch/axios/jQuery string-concat suffixes now extracted) and
  catalog content forms/links (`app/counterfactual_delete.py`);
  recon no longer early-stops at read sufficiency -- it keeps
  walking inside the same cap (spec first when only delete is
  missing, catalog-first with a known candidate) until a delete op
  is discovered. When none is, a labelled inferred REST candidate
  (`DELETE /collection/{id}`) is twin-calibrated on sacrificial
  objects: stranger-positive control proves existence before any
  verdict, unsupported candidate abstains inconclusive (never
  patched, never a finding). Disposable lifecycle per cell
  (create -> owner pre-state -> stranger/anon attempt -> owner
  verify gone/survives + collection-list verify vs soft-delete)
  with rollback/residue accounting after the sweep; account/admin
  and collection-wide (no id binding) deletes are never modelled
  or probed. Delete pricing expected 13 / worst 16 vs 32 matrix;
  fixture empty-recon totals: JS action delete proven 40 requests
  (recon 2, write 14), spec-hidden 42 (recon 3), catalog-form 43
  (recon 7), inferred 44 (recon 12), patched twin refuted in 42,
  soft-delete/unsupported abstain. VAmPI empty-recon live (local,
  killed after): 21 requests total (recon 2: shell + spec; spec
  declares no book delete), read VERIFIED retained, inferred
  DELETE /books/v1/{book_title} candidate refuted as existing by
  negative-twin HTTP 405 -- delete cells inconclusive (not clean),
  anon-create refuted, residue = 2 accounts + 2 books. Catalog
  unchanged 1689 (delete
  check ids already catalogued); GT 1158 -> 1160/1160 planted,
  0 clean/trap FP. Rails unchanged.
- Wave 16 webgoat-live (2026-12-31): Wave15's eight assignment-oracle
  classes measured live on WebGoat 2023.8 (fresh DB per run, Java 21,
  heap capped): baseline converted 0/8 (18 VERIFIED / 15 lesson, same
  as Wave13). Form-shape delivery fixes: orphan catalog pages (all
  forms fieldless, e.g. XXE) now get group probes; XXE external-entity
  proof is oracle flip + benign/nonexistent-file controls (live
  endpoints never echo file content) and accepts xxe/xml/comment
  action shapes; CSRF two-step flag flow (foreign-origin trigger
  returns flag, confirm-flag form accepts it, garbage control);
  missing-function hidden-menu form answered from admin links in the
  page; assignment budget fair-share (5/target+100, was flat 700
  starving late groups). Live after: 22 VERIFIED / 19 lesson
  (+XXE simple, +XXE content-type, +CSRF confirm-flag, +hidden-menu).
  Not converted, live-probed: SSRF (loopback fetch rejected, lesson
  flip is a relative-resource swap), auth-bypass (parameter removal
  does not flip in 2023.8), deserialization (page token is a plain
  String; flip needs a gadget class), traversal (upload/zip-slip
  shapes, query traversal WAF-blocked), privilege (no such form).
  Catalog unchanged at 1689 (no new check definitions).

- Wave 16 juice classes (2026-12-31): generic authorized proofs for
  the previously untouched classes, each differential with negative
  controls and a hardened-twin fixture, state-changing only under
  the auth-flow rails, secrets never stored. JWT forgery replay
  beyond alg=none: case variants, stripped signature, kid
  path-traversal (/dev/null empty key) and kid SQLi (UNION SELECT
  key), embedded-jwk self-signing (pure-stdlib RSA), RS->HS public
  key confusion reconstructed from JWKS -- all with escalated
  claims against rejected no-token/garbage controls. NoSQL
  operator injection: filter widening ($ne vs exact/$eq controls),
  operator-id mass update of reviews/comments (read-back + restore,
  same-collection read-back, _id shapes), operator-object login
  bypass. XXE: XML content-type switch and XML file upload
  (internal-entity canary + external-resolution error differential
  against a nonexistent canary path; no real file read). File
  upload: well-known upload-path discovery under discovered
  prefixes, HTML canary acceptance/retrieval, bounded 200KB size
  probe. Two-factor: enroll+confirm on the disposable account
  (TOTP secret in-memory only), fresh-login enforcement and
  empty/wrong-code verify probes, disable cleanup. Coupon:
  codes harvested from observed evidence only (never guessed),
  structured date/base64 transforms of expired codes, stacking,
  cross-account reuse, client-supplied discount tampering.
  Catalog 1689 -> 1708 (+19 proof-gated checks). Juice Shop local:
  cold 564 findings / 19 VERIFIED, 17/118 challenges, 184.5s
  (unchanged -- new proofs are authorized-gated); authorized
  580 / 27 VERIFIED, 27/118, 147.1s (baseline 576/25, 22/118;
  +Deprecated Interface, Forged Review, Upload Size, Upload Type,
  NoSQL Manipulation; XXE + NoSQL mass-update VERIFIED spot-checked).
  Honest limits: JWT forgery, 2FA bypass and coupon forgery did not
  convert on Juice (strict RS256 verify, no published JWKS, 2FA
  setup shape unconfirmed, coupon encoding not date-structured);
  HTML upload accepted but not retrievable there (LIKELY, not
  VERIFIED); no DoS-class probes (XXE/NoSQL/upload-size challenges
  beyond the bounded 200KB probe are not attempted).
- Wave 16 (2026-12-31): Fifth D4 lane: identity_sso GT 55 -> 104
  (offline corpus discovery over tenant snapshots + sign-in
  aggregates in app/identity_diff.py -- identity graph: guest/
  dormant/weak-MFA privileged accounts, service principals holding
  directory roles, orphaned/unverified-publisher high-privilege
  apps, credentials shared across tenants or prod/non-prod, stale
  app credentials, group-owner/dynamic-group escalation paths,
  federation MFA-claim trust, foreign redirect hosts, legacy/
  privileged-without-MFA/unknown/disabled/high-risk successful
  sign-ins -- privileged-role/high-privilege-scope/weak-auth intel,
  snapshot differential; discovery corpus-seeded offline, sign-in
  aggregates are provided data and never VERIFIED).
  Catalog 1689 -> 1724, GT 1158 -> 1207/1207, 0 clean/trap FP.

- Wave 15 (2026-12-31): Fourth D4 lane: api_security GT 50 -> 104
  (offline corpus discovery over service-contract snapshots +
  gateway-traffic aggregates, managed-gateway/deprecated-auth
  intel, snapshot differential; discovery corpus-seeded offline,
  traffic aggregates are provided data and never VERIFIED).
  Existing-lane misses fixed: OpenAPI local $ref schema resolution,
  optional-auth ``{}`` requirement, path-item parameters,
  space-separated scope strings, JWT algorithm lists + day/hour
  TTLs, GraphQL depth/complexity 0 as unbounded, auth-matrix
  status text ("200 OK"), dangerous upload extensions.
  Catalog 1654 -> 1687, GT 1104 -> 1158/1158, 0 clean/trap FP.
- Wave 15 counterfactual write-op auto (2026-12-31):
  auto-discovered WRITE-operation experiments
  (`app/counterfactual_write.py`) close the cells the multi-op engine
  cannot cover -- stranger/anonymous update and delete over sacrificial
  disposable canary objects (server-assigned-id delete included),
  anonymous create on authenticated resources
  (`counterfactual.anonymous_create_persisted`, catalog 1654 -> 1655) --
  with owner pre-state, stranger-positive and negative-twin calibration
  (patched twin refutes proof-gated, soft-accept without persistence
  never confirms), rollback reserve checked before any mutation,
  residue sweep with honest residue reporting, and joint pricing vs
  the full actor x object x operation matrix (fixture delete proof:
  13 write requests vs 80 matrix, expected 16, worst 22; patched twin refuted in 17; VAmPI
  empty-recon live: 18 requests total, read VERIFIED retained,
  anon-create refuted in 1 request, residue = 2 accounts + 2 books,
  no delete operation modelled there). Dry-run plans price the write
  cells; rails unchanged (authorized + allowlist + active-probe and
  state-changing approval + hard budget + kill switch).
- Wave 15 juice (2026-12-31): disposable-identity bootstrap now
  discovers user-collection registration (POST /api/Users-style, not
  only /register pages; SPA register routes no longer shadow it) and
  carries both email+username identity shapes when discovered login
  params are partial. New authorized proofs, each with negative
  controls and per-proof isolation: registration mass assignment
  verified via server-issued JWT claims when the profile omits role,
  basket/cart BOLA from login-issued cart ids, low-privilege catalog
  product tampering (read-back + restore), captcha answer disclosure
  + reuse and forged feedback ownership (wrong-answer control).
  Cold redirect-allowlist bypass (full allowed URL embedded in an
  attacker URL; plain attacker host must be blocked). BOLA candidates
  skip unsubstituted {id}/:id templates (literal replay crashed a
  fragile handler). Juice Shop local: cold 564 findings / 19 VERIFIED,
  17/118 challenges, 121.1s; authorized 576 / 25 VERIFIED, 22/118,
  133.0s, 4,046 requests (authorized baseline was 565/18, 16/118,
  292s -- bootstrap never converted). No new catalog checks
  (catalog stays 1654).

- Wave 14 (2026-12-31): Juice Shop UNION extraction converts live
  (error-oracle column count, single reflecting position, schema
  position walk, count-only credential proof -- no credential values
  requested or stored): cold real-bundle 562 findings / 18 VERIFIED,
  16/118 challenges, 118.7s uncontended wall. WebGoat catalog
  requests 1,534 -> ~1,014 (-34%) with 15 lesson VERIFIED retained;
  duplicate POSSIBLE CSRF/HTTP-login/autocomplete collapse to one
  systemic finding per origin (findings 269 -> 181). VulnerableApp
  redirect LEVEL_7 proven not browser-exploitable (8/9 is the honest
  ceiling; slash-strip/tab/C0/scheme-colon bypass family added, secure
  variants silent). Third D4 lane: email_security GT 69 -> 104
  (DMARC-report corpus discovery + portfolio differential, offline).
  Catalog 1625 -> 1654, GT 1069 -> 1104/1104, 0 clean/trap FP.

- Wave 14 intel refresh (2026-12-31): bundled intel refreshed via
  `intel update` from official feeds — CISA KEV 1,874 -> 1,882
  (catalog 2026.12.30, newest `dateAdded` 2026-12-30), FIRST EPSS
  10,000 scores dated 2026-12-30 (was 2026-12-29), total records
  40,380 -> 40,388, `intel verify --deep` clean. HackerOne/Nuclei
  feed URLs still 404 and fall back offline (counts unchanged:
  15,219 / 11,835). Fixed the bundled `cisa_kev.json` header lag
  (snapshot was stuck at catalog 2026.11.20 / 1,790 entries while the
  DB moved on): live update now atomically rewrites the snapshot from
  the fetched catalog, freshness labels warnings with the DB's newest
  KEV row when the snapshot drifts, and `intel verify` warns on
  snapshot/DB count drift. Full-feed snapshots also prune
  CISA-removed KEV entries (DB + FTS) and older-dated EPSS scores
  (5 stale EPSS rows pruned this refresh); small delta payloads never
  prune. `intel update` prints per-source status; scans remain
  offline and never auto-download intel.
## 6.0.0 — 2026-12-31

Waves 7-13 on top of the 5.0.0 line: discovery and proof on real,
complex local targets, the twin-calibrated counterfactual
authorization engine, a stateful chain executor, hard HTTP budgets,
and the first two D4-rated specialist lanes. The detailed entries
below are the record; this summary states what was actually measured
and what was not.

Measured on local targets only (single runs unless stated; no
external target was scanned for these numbers):

- VAmPI: cold (`--authorized`, root only) and seeded runs detect
  9/9 planted issues (8 VERIFIED + rate-limit LIKELY by design).
- WebGoat (authorized): 271 findings, 18 VERIFIED of which 15 are
  lesson proofs (IDOR, SQLi, JWT alg-none, price tampering, XSS),
  deterministic across two runs, 187s / 3,111 requests.
- Juice Shop cold (real production bundle, unauthenticated root):
  553 findings, 16 VERIFIED, 15/118 challenges. Challenge coverage
  is still low in absolute terms, the uncontended cold wall-time
  rerun is still owed, and UNION schema/credential extraction is
  fixture-proven only, not live-proven.
- VulnerableApp 2.3.0 (held-out, cold): 331 findings, 40 VERIFIED,
  145/145 ground-truth endpoints known, redirect bypass 8/9
  (LEVEL_7 unsolved), XXE VERIFIED by local attempt differential
  (no file-exfiltration probe), 0 secure-variant VERIFIED/LIKELY,
  229.5s. Scan time went up as coverage did.
- Counterfactual authorization: from empty recon, live
  auto-discovery manufactures the disposable identity universe and
  confirms BOLA/IDOR proof-gated VERIFIED on VAmPI in 17 requests
  total and on WebGoat in 45 (20 of them recon), inside one hard
  budget covering recon, manufacture, probes and cleanup. Content
  prioritisation is heuristic and can abstain on hint-free deep
  lessons; disposable accounts remain as reported residue.
- Dogfood false positives: the original self-dogfood was 97.7%
  false positives. After the Wave 7/11/12 fixes, a 12-run matrix
  over three friendly repos and then three unfriendly third-party
  release artifacts (Django, Scrapy, axios; never executed) ends at
  0 adjudicated false positives (65 findings, 57 real; Wave 13:
  66 findings with one additional real Django LOW, still 0 FP).
  That is three artifacts, not a general false-positive rate;
  axios JS is barely exercised by those lanes.
- Agent features: the Wave 6 agent evaluation found the planner
  budget soft (a 5-request budget still made 210 requests) and
  multi-step chaining broken as autonomous execution. 6.0.0
  enforces hard HTTP request/discovery/time budgets in the HTTP
  layer and ships the stateful chain executor (leaked credentials
  -> login -> authenticated re-crawl -> authz intents, dry-run by
  default, execution behind authorization/allowlist/approval/
  kill-switch/audit). Remaining agent limits: no sandbox/container
  isolation, WinRM is a transport stub that refuses without an
  injected transport, no MFA/CAPTCHA/WebAuthn/complex OAuth-SAML
  in the chain executor, and the AI proposer proposes only --
  deterministic validators decide truth.
- Specialist lanes: 29 lanes, two rated D4 (`osint_defense` since
  Wave 12, `mobile` since Wave 13; own corpus-seeded offline
  discovery, own intel, snapshot/version differential proof, 104
  planted GT cases each). Both discoveries are corpus-seeded
  offline -- not internet-wide, no store crawl, no bytecode taint
  or dynamic mobile lane. Every other lane is below D4 and mostly
  analyses provided data; provided-data findings are never
  VERIFIED.

Supporting counts (detail, not capability proof): check catalog
1,625 definitions; specialist ground truth 1,069/1,069 planted
issues found with 0 clean/trap false positives on WebRipper's own
planted corpus; 3,151 tests passed at the Wave 13 base. The
deterministic fixture benchmark in BENCHMARK.md (37 modelled
targets, 32 detected, 27 verified, F1 0.9014) is a modelled
fixture suite, not a real-target result.

Not claimed: DVGA (vulnerable GraphQL) was not run -- GraphQL gaps
were fixed on fixtures only. Juice Shop cold wall-time, WebGoat
generic-catalog request cost (1,503 requests is the cost centre,
with duplicate POSSIBLE CSRF/HTTP-login noise unfixed), and
VulnerableApp redirect LEVEL_7 remain open. Version is
single-sourced from `app.__version__` (package metadata, CLI
`--version`, MCP server version, SARIF/SBOM tool version and intel
stamps all derive from it).


- Wave 13 mobile D4 + npm range-unpinned FN fix: offline corpus
  discovery (`discover_mobile_corpus`: app snapshots/artifact paths ->
  package/signer/scheme/domain/endpoint/SDK graph; lookalike packages,
  multi-signer packages/App-Link domains, scheme/authority/component
  collisions, foreign credential + cleartext endpoints, signer-family
  permission outliers, SDK version skew) and version differential
  (`analyze_mobile_differential`: exported-component, permission,
  SDK-level, signer/scheme, endpoint, tracker-SDK, network-config and
  posture regressions; identical/improved/rotation-lineage silent) in
  `app/mobile_diff.py`, with snapshot posture, provider authorities and
  signing-blob fingerprints now recorded by the artifact analyzer.
  npm: `*`/`latest`/unbounded `>=`/wide ranges in package.json are one
  aggregated MEDIUM per manifest, caret/tilde ranges one aggregated LOW
  for app manifests without a lockfile; published-library caret ranges
  (axios dogfood shape), locked apps, workspace-ancestor lockfiles and
  peerDependencies stay clean.  Catalog 1598 -> 1625 (+26 mobile, +1
  supply_chain); specialist GT 1033 -> 1069 planted (mobile 70 -> 104,
  traps 9 -> 13; supply_chain 15 -> 17, traps 1 -> 2), 0 clean/trap FP.
  Lane depth: mobile D2.5 -> D4, second D4 lane; discovery is
  corpus-seeded offline (no store crawl) and there is still no
  bytecode taint or dynamic lane.

- Wave 12 osint_defense D4: offline seed-corpus discovery
  (`discover_assets`: CT/zone/sitemap/robots/crawl corpus -> classified
  asset graph with dependency edges, discovered lookalikes,
  mail-capable lookalikes, sensitive subdomains, takeover-prone
  CNAMEs, brand-on-foreign-host, corpus exfil/cleartext signals),
  generated permutation watchlist (`generate_lookalike_watchlist`,
  monitoring/intersection only -- nothing resolved or registered),
  snapshot differential proof (`analyze_osint_differential`: new
  lookalikes/subdomains/CNAMEs/dependencies, lookalike became
  mail-capable, DMARC/SPF/DKIM/MTA-STS regressions; identical
  snapshots silent), and detector gaps (script-URL credential form
  action, formless password-input exfil script, credential-page
  meta-refresh bounce, MTA-STS MX mismatch, malformed CAA).
  Catalog 1573 -> 1598 (+25 osint checks, lane 63 -> 88); specialist
  GT 1000 -> 1033 planted (osint 71 -> 104, traps 6 -> 10, clean
  controls +2), 0 clean/trap FP.  Lane depth: osint_defense D2.5 ->
  D4 (own discovery + own intel + GT >= 100; discovery is
  corpus-seeded offline, not internet-wide), first D4 lane.

- Wave 11 benchmark repair: WebGoat assignment-proof oracle +
  in-session priming (3 lesson VERIFIED: SQLi, XSS, price
  tampering; 147.5s / 2,088 requests, from 374.1s / 4,764);
  VAmPI cold and seeded 9/9 planted detected (rate-limit
  differential LIKELY, RegexDoS timing differential VERIFIED);
  held-out VulnerableApp 2.3.0 added to the rotation (cold:
  129/145 ground-truth endpoints known, 10 VERIFIED, 0
  secure-variant FP, from 0/145 before the discovery fixes);
  counterfactual lesson-catalog auto-model with form-auth
  manufacture (fixture VERIFIED in 16 requests, patched refuted
  in 15; real WebGoat model correct but oracle abstained);
  dogfood matrix to 0 FP on friendly repos; Juice Shop validator
  parallelisation (live cold wall-time still unproven that wave).
  Catalog 1,573; specialist GT 1,000/1,000 planted, 0 clean/trap
  FP; no D4 lane yet.
- Wave 10 re-benchmark: generic authenticated SPA catalog
  discovery (WebGoat authorized 37/37 lessons known, 209-211
  findings / 3 VERIFIED, no lesson VERIFIED yet that wave);
  AltoroJ SQLi login bypass VERIFIED (command injection an honest
  negative -- no exploitable sink in the default config); Juice
  Shop cold proof scanner (471 findings / 14 VERIFIED / 12/118
  challenges, 3,697 requests, wall-time unproven under
  contention); VAmPI seeded enumeration + password-change
  VERIFIED with disposable victim restored; counterfactual
  container+child multi-resource leak (2 VERIFIED HIGH, 20
  requests, cleanup 2/2). Held-out rotation still blocked that
  wave.
- Wave 9 counterfactual auto-discovery (`app/counterfactual_auto.py`):
  bare `--counterfactual` no longer needs a hand-written universe spec.
  Operations/auth/owned-object resources are modelled from the
  discovered OpenAPI document (JSON/YAML; well-known spec locations
  fetched only under execution rails when the surface is insufficient)
  and/or the captured session/endpoint surface (field names/types only,
  captured values never retained); disposable identities are registered
  (or configured sessions reused) and canaried
  owner-private/stranger-twin/public-trap/nonexistent objects
  manufactured with pre-state read-back verification; identity-swap,
  object-id-swap and negative-twin experiments run through the priced
  twin-calibrated engines (multi-operation when rollback is
  manufacturable), plus lifecycle pre/post-delete replay
  (`counterfactual.deleted_object_still_readable`) and the collection
  invariant (`counterfactual.collection_canary_leak`) -- catalog
  1566 -> 1568, counterfactual lane 7 -> 9 checks. Dry-run plan by
  default (zero requests); execution needs `--counterfactual-execute` +
  `--authorized` + allowlist + active-probe and state-changing
  approval, one hard `--counterfactual-budget` covers spec fetch,
  registration, manufacture, probes, lifecycle and cleanup, residue
  reported. New flags `--no-counterfactual-auto`,
  `--counterfactual-max-resources`; MCP `counterfactual_auto` /
  `counterfactual_max_resources`, and MCP bare `counterfactual` now
  auto-discovers instead of being refused. Planner hypotheses and the
  HTML report carry the auto-discovered model. Proof: cold local VAmPI
  (empty surface) BOLA confirmed proof-gated VERIFIED in 16 requests
  total; patched VAmPI refuted proof-gated in 17, zero findings.
- Wave 8 PyGoat lab flow: browser-less JS form execution model
  (`app/scanners/js_forms.py`) joins HTML form/input inventory with
  handler code -- mutated body objects, `FormData(form)`,
  `URLSearchParams` appends, XHR `setRequestHeader` -- and records
  the CSRF header name + literal parameter values on JS/wrapper
  requests; lab-manager start flows are executed (auth + CSRF
  header, bounded 8) when discovery finds a start/launch endpoint,
  the returned lab URL is scope-guarded (loopback / target host /
  subdomain only; unrelated public and metadata hosts never
  followed), and the lab origin is crawled bounded (16 pages) so
  its forms/JS inputs become vuln targets tagged `via_lab_start`
  (exact lab netlocs only join vuln scope); destructive manager
  actions (stop/delete/logout) are never executed by discovery;
  POST probes refresh rotating hidden CSRF tokens from the form
  page and send the cookie-matching CSRF header (scanner and
  validators); new command/code-injection probe family (shell
  separators + eval arithmetic canaries, hint-gated) with a
  two-canary proof validator (`app/validation/cmdi.py`);
  authenticated sessions are preserved end-to-end -- crawler,
  discovery consumers, CORS/BOLA replay and vuln fuzzing never
  follow logout/stop/delete actions (previously the crawl killed
  the session before lab starts ran, 401); shell "Unterminated
  quoted string" no longer matches the SQL error oracle (only the
  PostgreSQL phrasing). No new flags or catalog checks.
- Wave 8 JUICE lane (real frontend-bundle discovery): new
  `app/bundle_discovery.py` extracts SPA surface from production
  bundles -- relative route tables with nested `children`, API bases
  held in variables/properties (`this.host = this.hostServer +
  "/api/..."`, nearest-assignment wins when classes reuse the name)
  resolved at call sites, split/concatenated/template URL
  construction, webpack runtime chunk-filename maps and Vite
  `__vite__mapDeps` lazy chunks, and source-map references (external
  and inline data:). Endpoint discovery fetches lazy chunks over
  bounded rounds (app bundles prioritized over polyfills/vendor
  inside the existing 12 x 4MB budget), follows referenced source
  maps (<=6 x 8MB) into their original sources, scans downloaded
  `.map` files, and probe-verifies bundle-hinted well-known paths
  (`ftp/legal.md`, bare `security.txt`) against a soft-404 baseline
  so SPA shells do not become phantom endpoints. Concat fragments
  (`/checkout` in `"/rest/basket/"+id+"/checkout"`) are no longer
  emitted as endpoints. Client discovery merges the same bundle
  surface and reads bundles up to 4MB.
- Wave 8 VAmPI lane (cold auth flow + session preservation): new
  `auth_flow` scanner -- with `--authorized` plus an auth-consuming
  lane (`--bola`/`--api-security`/`--business-logic`/`--auth-session`,
  or explicit `--auth-flow`; `--no-auth-flow` opts out) it discovers
  register/login/profile endpoints from the OpenAPI/crawl surface
  (well-known spec fallback at the root), registers two disposable
  accounts, logs them in, and publishes tokens/test credentials to
  downstream lanes so BOLA/JWT/enumeration/rate-limit/password-change
  checks run cold; it also proves templated-path SQLi
  (control/true/false differential, replayed by the SQLi validator),
  canary-object BOLA (Identity A creates, Identity B reads the secret,
  anonymous denied), and registration mass assignment (privilege
  fields persisted on the profile endpoint vs a non-privileged
  baseline, disposable privileged account cleaned up). Session
  preservation: DB-init/reset routes (`/createdb` class) are never
  crawled, downloaded, or probed by discovery/access/cors/bola/
  business/vulns/api-security/validator/chain replay (a GET there
  wipes test accounts -- the seeded-session killer), business-logic
  mass-assignment probes skip password/delete routes, and the worker
  re-authenticates (or re-registers) disposable identities before
  each scanner if the session was invalidated. A 404 root is
  reachable surface, not "target unreachable" (seeded object paths
  that do not exist no longer abort the target). Login-oracle fixes:
  enumeration/password-change verification no longer treat HTTP 200
  `status: fail` as acceptance, and denial/success markers cover
  "Username does not exist" / "Password is not correct" /
  `auth_token`. Local VAmPI cold (root only, benchmark flags +
  `--authorized`): 7/9 planted VERIFIED + rate-limit LIKELY (was
  1/9); without `--authorized` unchanged at 37 findings / 5 VERIFIED
  and no accounts registered; seeded 6/6 targets complete with the
  operator session alive at the end.

- Wave 8 flagship deepen: multi-operation counterfactual experiments
  (`app/counterfactual_ops.py`). One disposable identity universe is
  tested across read/write/delete operations with a manufactured
  expected matrix per kind (shared-with/public grant read only), an
  independent verdict per operation, and joint exact decision-tree
  pricing that orders operations to reuse session calibration;
  plans/results carry measured request economy vs full-matrix,
  fixed-checklist and uncalibrated two-session-replay baselines
  (canonical 3-operation universe: expected ~25.3, actual 26, vs 114
  full matrix / 36 checklist). Write/delete probes run only on
  disposable objects with mandatory restore templates: snapshot,
  ledger-registered mutation, owner read-back verification
  (soft-accept/echo without persistence never proof), immediate
  rollback plus final sweep that kill switch/budget cannot block,
  rollback reserve before mutating, residue reported. Optional
  patched-twin universe is a negative control (twin confirming
  abstains; twin inconclusive downgrades VERIFIED to LIKELY).
  Catalog 1,566 checks (+4 write/delete counterfactual); ground
  truth 958/958 planted, 0 clean/trap FP (counterfactual lane
  9 planted / 10 traps). Write/delete proofs are not replayed by
  retest without the disposable universe.
- Wave 8 PERF (seeded scan wall time + request economy): seeded
  `--urls` mode no longer rescans the whole accumulated surface per
  seeded URL. One crawl surface is shared per origin+auth (seeded
  URLs outside it get a depth-1 mini-crawl merged in, skipping
  well-known probes and known assets); surface/discovery/offline
  scanners are memoized by (origin, path-shape, surface fingerprint,
  auth fingerprint); active scanners (vulns/cors/access/api-security/
  business/BOLA) filter candidates already tested, with capped
  sub-checks marking only candidates actually tested so freed caps
  go to untested endpoints; discovery fetches (script bundles, specs,
  endpoint parses), parsed templates, skill packs, and identical
  validation verdicts are cached; auth probes are throttled between
  scanners; read-only candidate checks run with bounded concurrency
  (workers-capped, sequential under operator delay); and a spent hard
  HTTP budget terminates remaining network scanners/seeded targets
  early instead of grinding through per-request denials. Opt out with
  `--no-seeded-cache`; per-run stats land in `seeded_perf`. Local
  fixture (8 seeded same-origin URLs, aggressive + templates/bola/
  access/business/api-security, 3ms server delay): 193.5s/7043
  requests -> 37.1s/1584 requests, with more unique findings
  (freed candidate caps reach previously crowded-out endpoints).

- Wave 7 discovery round 2 (benchmark re-run gaps): LIKE-search SQLi
  with masked errors is caught by a control-gated error-status
  differential (quote breaker 5xx vs benign/escaped-quote/double-quote
  controls), paren-close UNION payloads (`')) UNION ...`) reach the
  column-count oracle inside parenthesized `LIKE '%q%'` searches, and
  a LIKE boolean pair (`q%' AND '%'='` vs `'x`) lets the validator
  prove it; JS lab forms built by generic external lab-manager
  wrappers join with inline `onclick`/`data-endpoint` call sites
  (method/encoding from the wrapper definition, URL/params from the
  call site), and same-origin script bundles (script src,
  modulepreload, lazy `import()` chunks; bounded 12 x 4MB,
  scope-checked) are fetched cold when they never entered the
  downloaded surface, with bundle read caps raised past 1MB and
  JS/CSS prioritized under the crawl file cap; a clean 401 (or
  API-shaped 403) root is reachable surface, not "target
  unreachable" (HTML WAF 403 semantics unchanged); seeded `--urls`
  mode runs origin-passive scanners (headers/cookies/tech/tls/waf/
  cves/dns/portscan/paths/templates/jwt) once per origin instead of
  per seeded URL, while per-target discovery/active scanners still
  run per URL. No new flags, modules, or catalog checks.

- Wave 7 BOLA/JWT benchmark gaps: BOLA candidates cover versioned
  collection/slug objects (`/books/v1/<slug>`, version segment no
  longer mistaken for the id) with nested owner-only sensitive-field
  (`secret`) differential proof outranking an anonymous public
  subset, sensitive values redacted in proof, and adjacent-ID
  probing in a non-owner Identity B context; JWT weak HMAC signing
  keys are checked offline against a bounded dictionary (framework/
  tutorial defaults + trivial mutations) plus issuer/hostname-derived
  candidates, never sending forged tokens; SPA discovery extracts
  Angular/React/Vue nested `children` route tables, hash routes,
  `routerLink` arrays and template/concatenated routes into the
  surface; `--api-security` gains authorized login enumeration-oracle,
  synthetic-account login rate-limit, and unauthorized other-user
  password-change checks (test account only, state-changing approval,
  login-verified, password restored). No new flags, modules, or
  catalog checks (catalog stays 1559).
- Wave 7 flagship: twin-calibrated counterfactual authorization
  experiment engine (`app/counterfactual.py`). A disposable identity
  universe (owner/stranger/anonymous x private twin/shared/public/
  deleted canary objects, sessions referenced by source, credential
  keys in specs rejected) manufactures the expected access matrix;
  exact optimal-decision-tree pricing over patched / authenticated /
  anonymous / anonymous-only bypass / invalid-session / soft-404 /
  shape-leak hypotheses finds the cheapest decisive adaptive probe
  sequence under calibration controls (owner positive + deleted
  negative twin to confirm, + stranger positive control to refute;
  expected ~3.6 requests, worst 5, vs 15-cell full matrix). Dry-run
  by default; execution behind authorized + allowlist + active-probe
  approval + hard budget + kill switch + audit, read-only GET/HEAD.
  Exact canary leak is proof-gated VERIFIED, shape-only LIKELY/
  observed, broken controls/soft-404/429 inconclusive. Integrated
  with hypothesis planner (`counterfactual-authz`), exchange/coverage
  ledgers, HTML/JSON/CLI reports, CLI flags
  (`--counterfactual*`) and MCP (inline `counterfactual_spec`,
  `get_counterfactual_experiments`; 17 tools). Catalog 1,562 checks
  (+3 counterfactual); ground truth 953/953 planted, 0 clean/trap FP
  (112 traps). Registered as the 29th specialist lane (registry,
  D3 depth rating, benchmark mapping, specialist coverage and
  target-less spec-only planning included).

- Wave 7 discovery fixes (2026-12-31 varied-target benchmark):
  cold scans ingest discovered OpenAPI/Swagger specs (bounded common
  paths + path/template hints, scope-checked, parse-or-ignore) into
  the endpoint set; JS bundle/lab request extraction covers
  fetch/axios/XHR/jQuery/Angular-http template literals,
  concatenation, and JSON/FormData/URLSearchParams bodies with
  method/params/`content_type` fed to downstream scanners; SQLi
  gains JSON-body login auth-bypass differential and UNION
  column-count error oracle with negative controls (scanner stays
  LIKELY, validator proves); BFLA no longer treats a username
  segment (`/users/v1/admin`) or bare `/metrics` as CRITICAL and
  duplicates of exposure findings are absorbed; header/cookie/JWT/
  CORS noise collapses per origin across seeded URLs and
  JS-readable CSRF cookies (`csrftoken`/`XSRF-TOKEN`) are exempt
  from missing-HttpOnly by design. No new flags, modules, or
  catalog checks.

- Wave 7 dogfood fixes (2026-12-31 self-dogfood): SAST/privacy/
  supply-chain exclude `tests/`/`fixtures/`/`benchmarks/` trees by
  default (`--include-test-fixtures` opts in, tagged `fixture`,
  counted separately from the headline); privacy walks skip
  `.git`/`__pycache__`/binary/bytecode and suppress own-detector
  strings, with a source-tree input warning; CI/CD zero recognised
  files is a MEDIUM no-input finding (`cicd_pipeline.no_pipeline_found`),
  never grade A / coverage `ran`; supply chain also scans
  `dev-requirements.txt`, `pyproject.toml` and `setup.py`
  dependency declarations; `--template-budget` default 100 -> 500
  (covers the 154-template corpus) with loud truncation warnings
  in the run report and executive summary; `wr-exposed-dotenv`
  matches any one strong secret key instead of requiring three;
  SAST gains sink-only `sast.shell_true_string_command` and
  `sast.tls_verification_disabled` (scanner/probe-context exempt).
  Catalog 1,559 checks; specialist ground truth 949/949 planted,
  0 clean/trap FP.

- Specialist Wave 7 GT lift (lane 1): mobile 14->57, osint_defense
  14->58, email_security 14->57, sast_whitebox 14->45 planted
  ground-truth issues (924/924 total, 103 traps, 0 clean/trap FP;
  catalog unchanged at 1,524). Additive detector fixes from the
  new bundles: SAST JS LDAP/XXE, Go/Java template, Java
  code/NoSQL/dotted-URL SSRF, PHP XPath/NoSQL arrow receivers and
  a NoSQL operator gate that no longer trips on PHP variables;
  mobile empty trust-manager callbacks, always-true hostname
  verifier, verified-App-Link exported activity no longer flagged;
  OSINT DMARC pct>100; email structured banner/cleartext-mailbox/
  everyone-mention fields, "password is <value>" chat messages,
  and _key_on/_key_off alternation binding. Observed tier only;
  never VERIFIED from provided data; secrets redacted.

- Specialist Wave 6 (merged): 28 specialist lanes, check catalog
  1,524 IDs, specialist ground truth 763/763 planted found
  (760 distinct planted check IDs; 3 deliberate underscore-form
  repeats), 0 clean FP, 0 trap FP across 91 traps. Observed tier
  only; never VERIFIED from provided data.
- Specialist Wave 6 lane 1: new `voip_uc` lane (34 checks: SIP/RTP/SRTP,
  registrar/proxy, SBC, PBX dialplan/toll fraud, voicemail, phone
  provisioning, Teams/Zoom/Webex UC policy, emergency calling,
  recording retention/access; provided data only, never registers or
  calls) and physical facility deepening (28 checks: CCTV/NVR, alarm
  panels, visitor management, tailgating/door controls, elevator/
  HVAC/BMS, key management). Secrets redacted.
- Specialist Wave 6 (iot_ot + wireless depth): bounded in-memory
  firmware unpacking (zip/tar/cpio listing analysis, squashfs/uImage
  embedded-filesystem scan, update-signature/downgrade posture,
  archive-bomb/zip-slip refusal), OT protocol packs
  (S7/DNP3/BACnet/Modbus/EtherNet-IP/IEC 60870-5-104), and wireless
  pcap/pcapng correlation (handshake/PMKID indicators, deauth flood,
  rogue-AP timeline). 31 new checks.
- Specialist Wave 6 GT ratchet: thinnest lanes deepened (+69 planted:
  wireless +17, web3 +12, physical +16, iot_ot +12, network_ad +12;
  +17 traps, +5 clean controls). Physical detector now recognises
  underscore key=value forms (`mifare_classic=true`,
  `osdp_secure_channel=false`, `uid_only_auth=true`).
- Specialist Wave 6 final audit: benchmark/CWE/MITRE ATT&CK mapping for
  the check catalog (`app/benchmark_mapping.py`; framework families
  only, no invented clause numbers; CWE 1,451/1,524, ATT&CK 634/1,524,
  benchmark 1,524/1,524) surfaced in `checks list`, report
  `specialist_coverage` and MCP `list_specialist_lanes`; per-lane
  D1-D5 depth ratings with GT scores (`app/lane_depth.py`, README
  table guard-checked against the GT harness; no lane is D4);
  stale-claim sweep (spec lane count, live-specialist lane list).
- Specialist Wave 5: forensics EVTX/binary-artifact parsers + Sigma
  engine subset + cross-source correlation; new `detection_soc`
  (28 checks), `binary_malware` (31), `backup_resilience` (26) and
  promoted `ai_llm_mcp` (27) lanes. 27 specialist lanes, check
  catalog 1,431 IDs, GT 616/616 planted, 0 clean FP, 0 trap FP.
  Observed/simulated tiers only; never VERIFIED from provided data.

- Specialist Wave 4: new `network_infra` lane (32 checks): offline
  reachability simulation (ordered first-match-wins ACL evaluation,
  priority, CIDR containment, explicit deny precedence), multi-hop BFS
  pivot & choke-point graph (`app/graph_engine.py`), trust-boundary
  segmentation, exposed services (structured JSON/YAML, Nmap XML with
  XXE refusal, Nmap text/greppable, Masscan JSON, iptables/Cisco ACL),
  rule shadowing (bypass vs fail-closed), NAT/device/SNMP/VPN/peering
  posture, cross-lane chain (network reachability -> internal service).
  Plus live DNS/SMTP/CT checks for email_security + osint_defense,
  live TLS protocol/cipher/PQC/batch-GCD probing for crypto_tls, and
  privacy pre-consent differential / consent-flow analysis — live
  checks behind existing rails (allowlist, authorized, dry-run
  default, kill switch, audit). Merged on Wave 3: 23 specialist
  lanes, check catalog 1,294 IDs, GT 482/482 planted, 0 clean FP,
  0 trap FP. Never VERIFIED from provided data.

- Specialist Wave 2: cloud CIEM effective-permission + privesc graph
  (28 checks, simulated policy-math tier), container image/SBOM +
  binding-scoped RBAC path graph (25), new saas_posture lane (35),
  IaC parser library + thin lane (17), credential rails for
  authenticated read-only live checks (env-name/secret-store
  references only, fail-closed, dry-run default, kill/audit/redaction;
  fake-transport tested, no real credentials), first cross-lane chain
  (CI/CD OIDC -> cloud privesc -> K8s cluster-admin). 21 specialist
  lanes, check catalog 1,070 IDs, GT 362/362 planted, 0 clean FP,
  0/28 trap FP. Provided data only; never VERIFIED from provided data.

- Specialist Wave 0+1: check-catalog registry (965 stable check IDs,
  `checks list [--lane X]`, check-level coverage in reports),
  ingest-hardening library (bounded/archive/JSON/YAML/XML parsing),
  GT harness check-ID matching + trap cases + severity assertions
  (295/295 planted, 0 clean FP, 0/24 trap FP), and four new/promoted
  lanes — identity_sso (49 checks), host_endpoint (47),
  cicd_pipeline (38), api_security promoted to specialist lane (39) —
  plus reusable graph engine v1 and network_ad ADCS ESC-family +
  attack-path graph (SPN clean-control FP fixed by scoring).
  19 specialist lanes total; provided data only, observed/simulated
  tiers, never VERIFIED from provided data.

- Privacy lane depth (round 11): data-flow/egress analysis (PII fields to
  third-party domains, cleartext egress, hashed-identifier sharing), TCF v2
  and GPP consent-string parsing with stale/malformed/contradiction and
  Consent Mode v2 checks, tracker-SDK inventory with consent-gate and
  advertising-ID checks, retention-schedule vs actual config cross-checks,
  DSAR/export completeness, quasi-identifier re-identification risk
  (k-anonymity), and sensitive-inference detection. Provided data only,
  raw PII never stored, absence findings capped at POSSIBLE.
- Database lane depth (round 11): structured my.cnf/postgresql.conf/
  pg_hba/mongod.conf/redis.conf parsers with effective-value semantics
  (last-wins overrides, pg_hba first-match shadowing, client sections,
  unresolved-include absence suppression), unauthenticated-remote combo
  cross-checks, SHOW GRANTS/role-dump privilege analysis (wildcard
  scope/host, GRANT/ADMIN OPTION, superuser equivalents), NoSQL
  injection surface in provided code, connection-string credential/TLS
  analysis (URI/JDBC/ADO.NET, redacted), backup retention/encryption/
  restore/staleness cross-checks, and audit-logging config checks.
  Offline, provided data only, observed tier.
- Wireless/RF depth (round 11): WPA3 transition/SAE downgrade and
  hunting-and-pecking PWE, PMKID/802.11r/k/v roaming posture, enterprise
  EAP method/server-name/client-cert analysis, rogue/channel/time-series
  correlation, BLE advertisement/GATT depth, Thread/Matter, LoRaWAN
  ABP-vs-OTAA and NFC/RFID reader config — provided data only, absence
  findings POSSIBLE, secrets fingerprinted.

- Adversarial QA (round 10): credential-leak redaction hardening, ANSI/control
  stripping, poisoned-fixture parser bounds, template-regex ReDoS screen, and
  capped archive extraction.
- Integration audit (round 10): `api_security` fully wired (CLI/MCP/scan-plan/
  lanes), `list_specialist_lanes` MCP tool, confidence normalization, dead
  code removed; docs reconciled with every flag, lane, and MCP tool.
- Release readiness (improvement round 10): `pyproject.toml` packaging with
  a `webripper` console script, `python -m app` entry point, package data
  (template corpus, offline intel DB/data, skill packs, example plan, icon)
  included in wheel and sdist, `packaging`/`yarl` declared as direct
  dependencies, and this changelog.

## 5.0.0

Previous release line. Includes improvement rounds 1–9 on top of the
universal-toolkit build:

- Round 9: EPSS/KEV intel prioritization, stale-intel handling and DB
  integrity verification; authorized live checks for cloud/mobile/container
  lanes; template corpus expanded 44 → 154 original checks; reporting depth
  (executive summary, cross-lane priority queue, trend vs previous run).
- Round 8: unified specialist registry and coverage accounting, combined
  multi-lane runs, measured ground-truth detection harness, hardening
  (redaction leaks, ReDoS, deep-JSON recursion, wrong-type crashes,
  placeholder false positives), and specialist-module performance bounds.
- Round 7: offline specialist lanes for privacy/compliance, blockchain/Web3,
  database, and email/messaging security over provided data.
- Round 6: offline specialist lanes for IoT/OT, OSINT/social-engineering
  defense, physical/hardware, and wireless/RF.
- Round 5: offline specialist lanes for forensics/IR, container/Kubernetes,
  crypto/TLS, and network/Active Directory.
- Round 4: AI/LLM, cloud, mobile, and supply-chain depth lanes.
- Round 3: detection depth (SSTI, CRLF, modern JWT/OAuth, ACL path
  normalization), API depth (gRPC/GraphQL, mass assignment, BOPLA/BFLA),
  auth/session depth, and resilience (cancellable backoff, memory bounds,
  checkpoint fixes).
- Round 2: documentation/CLI reconciliation, report-generation hardening
  (escaping, strict JSON, SARIF validity, redaction), self-security
  (credential redaction, flag/SSRF/formula injection blocks), CLI UX
  validation.
- Round 1: core bug fixes, false-positive tightening with negative tests,
  edge-case hardening (IPv6, malformed responses, redirects, huge bodies,
  unicode, timeouts), and scan-path performance work.
- Universal toolkit: finding tiers and modes, live-execution red-team core
  behind allowlist/authorization/approval/audit/kill-switch/dry-run rails,
  native YAML template-check engine and original template corpus, exchange
  and coverage ledgers, SARIF 2.1.0 export, MCP server, watch mode,
  benchmark/ground-truth harness, and the offline scenario-intelligence DB.
