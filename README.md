# Rasad · رَصْد

Replays recorded attacks through SigmaHQ's rules, measures what they catch, and ranks which alert to read first.

[![ci](https://github.com/Mustafa-elsherif/rasad-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/Mustafa-elsherif/rasad-soc/actions/workflows/ci.yml)
[![security](https://github.com/Mustafa-elsherif/rasad-soc/actions/workflows/security.yml/badge.svg)](https://github.com/Mustafa-elsherif/rasad-soc/actions/workflows/security.yml)
[![licence](https://img.shields.io/badge/licence-MIT-e8b04b)](LICENSE)

A security operations centre lives on alerts, and most alerts are noise. Rasad takes the 99 Windows attacks that the Open Threat Research Forge recorded in a lab (757,375 events, each recording labelled with its ATT&CK technique), runs every one of SigmaHQ's 2,425 Windows rules over them with its own Sigma engine, and asks two questions: which attacks set off a rule that names them, and in what order should an analyst read the alerts so that rule comes first?

[**Open the watch**](https://mustafa-elsherif.github.io/rasad-soc/) · [Evaluation](docs/evaluation.md) · [Architecture](docs/architecture.md)

![The 74-inch mirror made for Egypt's Helwan observatory, beside the headline numbers](docs/images/hero.webp)

*Rasad* (رَصْد) is Arabic for keeping watch, the root of *marsad*, an observatory. The page is built around the 74-inch mirror cast in 1948 for Egypt's observatory at Helwan.

## Results

| | |
|---|---|
| Recordings caught by a rule naming their technique | **65 of 99** |
| Rules that fired at least once | 248 of 2,425 |
| Rules fired per recording, median | 5 |
| A rule that fires in 70 of 99 recordings | User Logoff Event |

**Which alert first?** Over the 65 caught recordings, the share where the right rule is the first one read:

![How often is the right alert first?. Share of caught attacks, by the order in which alerts are read.](docs/diagrams/results.webp)

| Order | Right rule first | In the top 3 | Mean reciprocal rank |
|---|---|---|---|
| **Sigma level, then rarity** | **66%** | **92%** | **0.79** |
| Rarity alone | 62% | 91% | 0.74 |
| Sigma level alone | 49% | 86% | 0.67 |
| Most alerts first | 28% | 66% | 0.50 |

Severity is honest in order (a critical firing names the attack 69% of the time, an informational one 2%), but two thirds of high-level firings point elsewhere. Rarity is how many of the other 98 recordings the same rule also fired in. Ordering by severity alone leaves many ties; breaking them with rarity puts the attack first in two cases out of three, and ordering by alert volume, as a busy dashboard does, is the worst of all.

![Five orders compared](docs/images/orders.webp)

![The alert queue of the Mimikatz recording: both rules that name the attack come first](docs/images/queue.webp)

<p align="center"><img src="docs/images/phone.webp" width="300" alt="The comparison on a phone"></p>

Switching off low and informational rules halves the alerts and loses one caught recording; switching on only "stable" rules catches 10. The rules catch persistence best (11 of 12) and discovery worst (4 of 10). Of the 34 recordings missed, only 4 set off no rule at all; the others set off only unrelated ones. The [evaluation](docs/evaluation.md) lists them all.

## How it works

![How it works. 99 attacks: 757,375 events recorded on Windows. Translation: Each event to the log source that a rule expects. Sigma engine: 2,425 rules, exactly as written (A rule it cannot run is refused). Which rule was right: It names the technique that was used. Order: Severity first, then rarity.](docs/diagrams/how-it-works.webp)

## Run it

```bash
pip install git+https://github.com/Mustafa-elsherif/rasad-soc
rasad fetch                       # OTRF's recordings and SigmaHQ's rules at pinned commits
rasad scan data/Security-Datasets/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip
```

Or with Docker: `docker build -t rasad . && docker run --rm --entrypoint sh rasad -c 'rasad fetch && rasad scan <file>'`.

`scan` reads a zip, a tar.gz or a file of JSON lines, runs the rules and lists those that fired, severity first, then rarity. `--min-level medium` leaves out low and informational rules; `--json` prints the list for another tool. To repeat every number: `python scripts/run_rules.py && python scripts/evaluate.py`, about three minutes on two cores.

## The engine

[`sigma.py`](src/rasad/sigma.py) compiles a Sigma rule into a test of one event: all common modifiers (contains, startswith, endswith, all, re, windash, cidr, base64offset, wide, exists, fieldref, cased and the comparisons), wildcards with escapes, keyword lists and full conditions. What it does not do, such as aggregations, it refuses at compile time instead of guessing; only one rule of 2,425 was refused, for listening to a log source with no events here. It has 24 tests drawn from the Sigma specification.

## بالعربية

رَصْد يعيد تشغيل ٩٩ هجومًا مسجّلًا على ويندوز عبر ٢٬٤٢٥ قاعدة كشف من مجتمع Sigma، بمحرّك قواعد مكتوب من الصفر. القواعد تلتقط ٦٥ هجومًا منها. والسؤال الأهم لمحلل مركز العمليات الأمنية: أي تنبيه يقرأ أولًا؟ الترتيب بالخطورة وحدها يضع التنبيه الصحيح أولًا في ٤٩٪ من الحالات، وإضافة الندرة (كم مرة تنطلق القاعدة في تسجيلات أخرى) ترفعها إلى ٦٦٪.

## Credits

Recordings: [Security-Datasets](https://github.com/OTRF/Security-Datasets) by the Open Threat Research Forge, MIT. Rules: [SigmaHQ](https://github.com/SigmaHQ/sigma), Detection Rule License 1.1; they are downloaded, not copied here. Photograph: the Helwan 74-inch mirror, Grubb Parsons collection at Tyne & Wear Archives & Museums, no known copyright restrictions. Typefaces: Instrument Serif, Public Sans, IBM Plex Mono and Reem Kufi, SIL Open Font License. See [CREDITS.md](CREDITS.md).

Code: MIT, Mustafa ElSherif.
