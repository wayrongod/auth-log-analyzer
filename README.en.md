# auth-log-analyzer

**English** | [Русский](README.md)

Simple parser for Linux SSH auth logs.

I wrote it to quickly see brute-force attempts and suspicious successful logins without opening the whole log manually.

## What it shows

- failed login count
- accepted login count
- top source IPs for failed attempts
- most targeted usernames
- invalid usernames
- successful logins from IPs that also had failures

## Usage

```bash
python3 analyzer.py /var/log/auth.log
```

Save output to file:

```bash
python3 analyzer.py /var/log/auth.log --out report.txt
```

## Notes

- Works with common OpenSSH log formats.
- Tested on Ubuntu auth logs.
- For real investigations I would also check time windows and correlate with firewall logs.
