# APK Permission Analyzer

A small Python tool (standard library only) that reads an Android
`AndroidManifest.xml` (text form) or a plain permissions list, flags
dangerous permissions and risky combinations, scores the risk, and writes
a Markdown report.

Built as a learning/portfolio project by Deeksha Reddy, a Security Analyst
working in SOC operations and Android malware analysis. It is a triage aid,
not a malware verdict: permissions show what an app *can* do, and findings
should be confirmed with static/dynamic analysis (for example JADX, Frida
and traffic inspection).

## Usage
```bash
# Analyse a manifest
python3 src/analyzer.py samples/suspicious-manifest.xml

# Analyse a permissions list (one permission per line)
python3 src/analyzer.py samples/benign-permissions.txt

# Save the report to a file
python3 src/analyzer.py samples/suspicious-manifest.xml -o report.md
```

## What it flags
- Dangerous permissions: SMS read/send, accessibility service, overlay
  (`SYSTEM_ALERT_WINDOW`), device admin, install packages, record audio,
  read contacts/call log, fine location, and more.
- Risky combinations, for example:
  - `READ_SMS` + `INTERNET` — possible OTP/message theft and exfiltration
  - Accessibility + overlay — possible credential phishing / tapjacking
  - Device admin + `BIND_ACCESSIBILITY_SERVICE` — hard-to-remove spyware pattern
  - `RECORD_AUDIO` + `INTERNET` — possible audio exfiltration
- A simple 0–100 risk score with a Low / Medium / High / Critical rating.

## Tests
```bash
python3 -m unittest discover -s tests -v
```

## Interview explanation (30 seconds)
"In Android malware triage, the manifest is the first thing I check. This
tool automates that first pass: it extracts requested permissions, flags
dangerous ones and combinations I see in banking trojans and spyware —
like SMS plus internet for OTP theft, or accessibility plus overlay for
phishing — and produces a scored report so an analyst knows where to dig
deeper with JADX or Frida."
