# Architecture

```
pinned git commits ──► source.py ──► datasets.py (techniques, files)
                                    events.py   (two log shapes, normalised)
SigmaHQ rules ─────► engine.py ──► sigma.py   (compile each rule once)
                                    logsource.py (event → Sigma log sources)
                       │
             run_rules.py (two processes) ──► data/alerts.json ──► evaluate.py ──► results.json, page data
```

**Compile once.** Each rule becomes a tree of small Python closures. Values are lower-cased once per test; exact, prefix, suffix and containment tests use plain string operations, and only values with inner wildcards fall back to fnmatch.

**Index by source.** Rules are grouped by their log source. An event only meets the rules of the sources it belongs to: a Sysmon process access event never meets a PowerShell rule. The whole replay takes about three minutes on two cores.

**Refuse, do not guess.** A rule the engine cannot run exactly (aggregations, unknown modifiers, malformed conditions) is counted and left out, so a missed detection is never an engine's silent mistake.

**Security 4688 as process creation.** Sigma's process creation rules use Sysmon's field names; for 4688 the engine offers NewProcessName as Image and ParentProcessName as ParentImage, as Sigma's Windows pipelines do.
