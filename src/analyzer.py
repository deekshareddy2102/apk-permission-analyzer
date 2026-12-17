"""APK Permission Analyzer (standard library only).

Reads an AndroidManifest.xml text file or a permissions list, flags
dangerous permissions and risky combinations, scores risk, and prints a
Markdown report. Triage aid only -- not a malware verdict.
"""
import argparse
import re
import sys
from pathlib import Path

# permission -> (points, why it matters)
DANGEROUS = {
    "READ_SMS": (15, "Can read SMS, including OTPs"),
    "RECEIVE_SMS": (12, "Can intercept incoming SMS/OTPs"),
    "SEND_SMS": (12, "Can send SMS (premium-rate fraud, spam)"),
    "BIND_ACCESSIBILITY_SERVICE": (20, "Accessibility can read screen content and perform actions"),
    "SYSTEM_ALERT_WINDOW": (15, "Can draw overlays over other apps (phishing/tapjacking)"),
    "BIND_DEVICE_ADMIN": (18, "Device admin makes the app hard to uninstall"),
    "REQUEST_INSTALL_PACKAGES": (15, "Can install other APKs (dropper behaviour)"),
    "INSTALL_PACKAGES": (18, "Can silently install packages"),
    "RECORD_AUDIO": (12, "Can record microphone audio"),
    "READ_CONTACTS": (8, "Can read the address book"),
    "READ_CALL_LOG": (10, "Can read call history"),
    "ACCESS_FINE_LOCATION": (8, "Precise location tracking"),
    "READ_EXTERNAL_STORAGE": (6, "Can read shared files/photos"),
    "WRITE_EXTERNAL_STORAGE": (6, "Can modify shared files"),
    "READ_PHONE_STATE": (6, "Device identifiers and call state"),
    "CALL_PHONE": (8, "Can place calls without confirmation"),
    "GET_ACCOUNTS": (6, "Can enumerate accounts on the device"),
    "RECEIVE_BOOT_COMPLETED": (5, "Starts automatically on boot (persistence)"),
    "FOREGROUND_SERVICE": (4, "Runs persistently in the foreground"),
    "QUERY_ALL_PACKAGES": (6, "Can list all installed apps (targeting/recon)"),
    "MANAGE_EXTERNAL_STORAGE": (12, "Broad access to shared storage"),
}

# (required set, points, explanation)
COMBINATIONS = [
    ({"READ_SMS", "INTERNET"}, 20, "SMS + INTERNET: possible OTP theft and exfiltration"),
    ({"RECEIVE_SMS", "INTERNET"}, 18, "Intercept SMS + INTERNET: possible OTP forwarding"),
    ({"BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW"}, 25,
     "Accessibility + overlay: possible credential phishing / tapjacking"),
    ({"BIND_DEVICE_ADMIN", "BIND_ACCESSIBILITY_SERVICE"}, 20,
     "Device admin + accessibility: hard-to-remove spyware pattern"),
    ({"RECORD_AUDIO", "INTERNET"}, 15, "Microphone + INTERNET: possible audio exfiltration"),
    ({"READ_CONTACTS", "INTERNET"}, 10, "Contacts + INTERNET: possible contact exfiltration"),
    ({"ACCESS_FINE_LOCATION", "INTERNET"}, 10, "Location + INTERNET: possible location tracking upload"),
    ({"REQUEST_INSTALL_PACKAGES", "INTERNET"}, 15, "Download + install APKs: dropper behaviour"),
    ({"READ_SMS", "SEND_SMS"}, 10, "Read and send SMS: worm/fraud pattern"),
]

PERMISSION_RE = re.compile(r"android\.permission\.([A-Z_]+)")
SERVICE_RE = re.compile(r"android\.permission\.(BIND_[A-Z_]+)")

def extract_permissions(text):
    """Extract short permission names from manifest XML or a plain list."""
    found = set(PERMISSION_RE.findall(text))
    for line in text.splitlines():
        token = line.strip().upper()
        if re.fullmatch(r"[A-Z_]{3,}", token):
            found.add(token)
    return found

def analyse(permissions):
    """Return (score, rating, findings, combination_hits)."""
    findings = []
    score = 0
    for perm in sorted(permissions):
        if perm in DANGEROUS:
            points, why = DANGEROUS[perm]
            score += points
            findings.append((perm, points, why))
    combos = []
    for required, points, why in COMBINATIONS:
        if required.issubset(permissions):
            score += points
            combos.append((sorted(required), points, why))
    score = min(score, 100)
    if score >= 70:
        rating = "Critical"
    elif score >= 45:
        rating = "High"
    elif score >= 20:
        rating = "Medium"
    else:
        rating = "Low"
    return score, rating, findings, combos

def build_report(source_name, permissions):
    score, rating, findings, combos = analyse(permissions)
    lines = [
        f"# APK Permission Report: {source_name}",
        "",
        f"- Permissions requested: {len(permissions)}",
        f"- Risk score: **{score}/100 ({rating})**",
        "",
        "## Dangerous permissions",
    ]
    if findings:
        lines += ["| Permission | Points | Why it matters |", "|---|---|---|"]
        lines += [f"| {p} | {pts} | {why} |" for p, pts, why in findings]
    else:
        lines.append("None of the tracked dangerous permissions were requested.")
    lines += ["", "## Risky combinations"]
    if combos:
        lines += [f"- **{' + '.join(perms)}** (+{pts}): {why}" for perms, pts, why in combos]
    else:
        lines.append("No tracked risky combinations found.")
    lines += ["", "## All permissions",
              ", ".join(sorted(permissions)) or "(none found)", "",
              "> Triage aid only: permissions show capability, not intent. "
              "Confirm with static/dynamic analysis before a verdict.", ""]
    return "\n".join(lines)

def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyse Android permissions for risk.")
    parser.add_argument("input", help="AndroidManifest.xml text file or permissions list")
    parser.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    args = parser.parse_args(argv)
    text = Path(args.input).read_text(encoding="utf-8", errors="ignore")
    report = build_report(Path(args.input).name, extract_permissions(text))
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(report)
    return 0

if __name__ == "__main__":
    sys.exit(main())
