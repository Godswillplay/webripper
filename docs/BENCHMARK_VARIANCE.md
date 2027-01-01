# Live benchmark repeat-run variance

A single live run cannot distinguish a real regression from run-to-run
noise. Before quoting a live number as a change, rerun the same
target/mode at least twice, each time from a fresh target database
(fresh HOME for WebGoat, restarted container/JAR for VulnerableApp,
fresh SQLite copy for Juice Shop), sequentially, with identical flags,
and compare the JSON reports:

```bash
python -m benchmarks.variance run1.json run2.json
```

The guard reports per-run findings / VERIFIED / wall time, their
range/mean/stdev across runs, and the normalized finding identities
that are not present (at the same multiplicity) in every run.
Normalization drops host/port and collapses digit runs and long hex
tokens in titles and URL paths, so manufactured usernames, object ids
and canary values do not read as variance.

Verdict rules (exit 1 = unstable):

- Any VERIFIED identity present in some but not all runs is a flaky
  proof and always trips the guard, even when the VERIFIED count is
  unchanged (one proof swapping for another is still nondeterminism).
- Findings range above `max(2, 1% of mean)` trips the guard
  (`--max-findings-range` overrides). Small POSSIBLE/observed churn
  inside the allowance is listed, not hidden.
- Wall-time max/min above 1.5 trips the guard
  (`--max-wall-ratio` overrides, `--ignore-wall` reports the spread
  without tripping). Wall time also reflects host load, so rerun on
  an idle host before treating a wall trip as a scanner change;
  findings/VERIFIED trips are the scanner signal.

Measured Wave 46 (a774ae1, fresh DB each, identical flags): WebGoat
authorized 194 findings / 32 VERIFIED in both runs (wall 231.9s vs
196.4s, ratio 1.18); VulnerableApp cold 330 / 40 in both runs plus a
third confirmation run (wall 66.0s / 334.5s / 203.0s). Normalized
finding and VERIFIED identity sets were identical across every run —
zero unstable identities. The VulnerableApp wall spread tracked host
load from sibling lanes on the shared VM (load average ~4.5 on a
1.5-CPU cell during the slow runs), not scanner work: surface counts
and finding sets were unchanged. Findings are deterministic on these
targets; wall time on a contended host is not a scanner signal.

Protocol notes from the Wave 46 variance lane (WebGoat authorized x2,
VulnerableApp cold x2, fresh DB each): keep servers sequential (a
leftover target contending for RAM inflates wall time and can starve
timing-sensitive lanes), kill servers by exact PID and verify ports
are free, and record the harness flags with the numbers — a variance
claim without identical flags and fresh state is not a variance claim.
Launch servers with `exec` inside the subshell
(`(cd dir && exec env ... java -jar ...) &`) so `$!` is the server
PID: with a plain `cd dir && java ... &`, `$!` is the subshell, the
kill misses the JVM, and the next "fresh" run silently scans the
previous run's database on the still-bound port — the Wave 46 lane
caught exactly this between its two WebGoat runs and discarded the
contaminated second run.
