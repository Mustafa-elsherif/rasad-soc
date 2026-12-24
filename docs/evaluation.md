# Evaluation

Raw numbers: [`results.json`](results.json). Run `python scripts/run_rules.py && python scripts/evaluate.py` to repeat them; CI does, and fails if they change.

## Method

**Recordings.** The 99 Windows atomic datasets of OTRF's Security-Datasets at commit `d9d40ef` that have host logs and an ATT&CK mapping: 757,375 events from Sysmon, the Security log and PowerShell. Each recording is one attack in a lab with background activity around it.

**Rules.** All 2,425 Windows rules of SigmaHQ at commit `7e5653f`, whatever their status. One was refused: its log source has no events here.

**Caught.** A recording is caught when a rule that fired on it names one of its techniques, at the technique level (T1003.002 counts for T1003.001). A rule can name the right technique by coincidence, firing on the background; this measure does not tell those cases apart.

**Order.** For each caught recording, the rules that fired are sorted, and the score is the position of the first rule that names the technique. Ties are broken at random and the expected position is used. Rarity is the number of the other 98 recordings in which the same rule fired, so a recording's own alerts never count toward it.

## Triage

| Order | Right rule first | In the top 3 | Median position | Mean reciprocal rank |
|---|---|---|---|---|
| Sigma level | 49% | 86% | 1.5 | 0.67 |
| Rarity | 62% | 91% | 1.33 | 0.74 |
| Level, then rarity | 66% | 92% | 1.0 | 0.79 |
| Rarity, then level | 66% | 92% | 1.0 | 0.79 |
| Most alerts first | 28% | 66% | 2.33 | 0.50 |

Severity alone ties often: five levels for a median of five rules. Rarity breaks the ties well because the background of the lab is the same in every recording, so the rules it sets off fire everywhere. In a real network the same idea needs a baseline from the network itself.

## What a level is worth

How often a rule firing of each Sigma level names the technique of the recording it fired on:

| Level | Firings | Name the attack |
|---|---|---|
| critical | 13 | 69% |
| high | 233 | 34% |
| medium | 250 | 26% |
| low | 94 | 11% |
| informational | 133 | 2% |

The levels are honest in order: higher levels are right more often. But two thirds of high-level firings point at something other than the recorded attack, which is why severity alone puts the right alert first only half the time.

Of the rules that fired, 228 have status test, 14 stable and 6 experimental; 14 of the 54 stable rules fired at all.

## Deploying fewer rules

Teams rarely switch on every rule. What each common choice keeps:

| Rules switched on | Rules | Recordings caught | Alerts per recording, median |
|---|---|---|---|
| All | 2,425 | 65 | 17 |
| Medium and above | 2,260 | 64 | 9 |
| High and critical only | 1,231 | 47 | 4 |
| Stable and test | 2,244 | 65 | 16 |
| Stable only | 54 | 10 | 0 |

Dropping low and informational rules halves the alerts and loses one recording. Keeping only "stable" rules, the status SigmaHQ gives its most tested rules, loses almost everything: few rules ever reach it.

## Caught, by tactic

| Tactic | Caught |
|---|---|
| Persistence | 11 of 12 |
| Credential access | 16 of 20 |
| Execution | 14 of 18 |
| Privilege escalation | 10 of 13 |
| Defense evasion | 20 of 32 |
| Lateral movement | 16 of 26 |
| Collection | 1 of 2 |
| Discovery | 4 of 10 |

## Missed

| Recording | Technique | Rules that fired |
|---|---|---|
| Empire Powerview Add-DomainObjectAcl | T1222 | 4 |
| Empire Net Local Administrators Group | T1069 | 2 |
| Empire Net Domain Users | T1087 | 2 |
| Empire Shell Net Domain Admins | T1069 | 3 |
| Empire WDigest Downgrade | T1112 | 2 |
| Empire Invoke DCOM ShellWindows | T1021 | 12 |
| Empire Mimikatz Extract Kerberos Keys | T1003 | 3 |
| Empire Remote Get Session | T1049 | 4 |
| Empire Mimikatz SAM Extract Hashes | T1003 | 3 |
| Covenant SC.exe Utility Query | T1021 | 1 |
| Covenant SharpSC Query | T1021 | 1 |
| Covenant SharpSC Create | T1021 | 1 |
| Covenant SharpSC Stop Service | T1021 | 3 |
| Covenant GetDomainGroup Domain Admins | T1069 | 2 |
| Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | T1210 | 3 |
| DCOM ExecuteExcel4macro | T1021 | 4 |
| DCOM RegisterXLL | T1021 | 4 |
| UI Prompt For Credentials Function | T1056 | 0 |
| Netsh Open FW Proxy Ports | T1562 | 2 |
| Register-CimProvider Execute Dll | T1218 | 3 |
| Process Herpaderping Mimikatz | T1055 | 2 |
| Windows Vault Web Credentials | T1055 | 0 |
| Python HTTP Server | T1059 | 1 |
| PowerShell HTTP Listener | T1059 | 0 |
| Seatbelt Group User Discovery | T1012 | 1 |
| Remote Scheduled Task Modification | T1053 | 4 |
| Export ADFS Database Configuration Remotely | T0000 | 0 |
| Disabling Windows Event Logging via Audit Policy Modification | T1562 | 7 |
| Disabling Process Command Line Logging via Registry Modification | T1562 | 2 |
| Modifying Security Event Log File Path via Modification of Log Configuration | T1562 | 6 |
| Stopping Event Log Service via Modification of Start Up Type | T1562 | 11 |
| Stopping Event Log Service after Stopping Depending Services | T1562 | 13 |
| Stopping Event Logging via Creation of MiniNt Registry Key | T1562 | 15 |
| Dumping NTDS.dit using NinjaCopy | T1003 | 13 |

Most misses are discovery commands (net group, net localgroup), remote execution through DCOM or the service manager, and turning event logging off, which is hard to see from the logs it turns off. Whether a rule exists for each and does not fit these recordings, or no rule exists, is not checked here.

## Limits

- One lab, one set of tools (Empire, Covenant, Metasploit, built-in commands). An attacker who knows the rules can avoid them.
- The rarity counts come from the same 99 recordings, leaving each one out of its own count; a new network needs its own.
- Technique labels are per recording, not per event.
