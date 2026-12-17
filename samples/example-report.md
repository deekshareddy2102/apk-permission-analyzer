# Example report (generated from samples/suspicious-manifest.xml)

Run `python3 src/analyzer.py samples/suspicious-manifest.xml` to regenerate.
Expected result: risk score 100/100 (Critical), with SMS+INTERNET,
accessibility+overlay and device-admin combinations flagged.

The benign sample (`samples/benign-permissions.txt`) scores 0/100 (Low).
