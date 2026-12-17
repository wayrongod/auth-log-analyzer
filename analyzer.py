#!/usr/bin/env python3

import argparse
import re
from collections import Counter
from datetime import datetime

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
ACCEPTED_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")


def parse_lines(lines):
    failed = []
    accepted = []
    invalid_users = []
    for line in lines:
        m = FAILED_RE.search(line)
        if m:
            failed.append({"user": m.group("user"), "ip": m.group("ip"), "line": line.strip()})
            continue
        m = ACCEPTED_RE.search(line)
        if m:
            accepted.append({"user": m.group("user"), "ip": m.group("ip"), "line": line.strip()})
            continue
        m = INVALID_RE.search(line)
        if m:
            invalid_users.append({"user": m.group("user"), "ip": m.group("ip")})
    return failed, accepted, invalid_users


def find_success_after_fail(failed, accepted):
    failed_ips = {x["ip"] for x in failed}
    hits = []
    for a in accepted:
        if a["ip"] in failed_ips:
            hits.append(a)
    return hits


def print_report(path, failed, accepted, invalid_users):
    failed_ips = Counter(x["ip"] for x in failed)
    failed_users = Counter(x["user"] for x in failed)
    accepted_ips = Counter(x["ip"] for x in accepted)
    invalid = Counter(x["user"] for x in invalid_users)
    suspicious = find_success_after_fail(failed, accepted)

    print(f"file: {path}")
    print(f"generated: {datetime.now().isoformat(timespec='seconds')}")
    print("")
    print(f"failed logins: {len(failed)}")
    print(f"accepted logins: {len(accepted)}")
    print(f"invalid user attempts: {len(invalid_users)}")
    print("")

    print("top failed IPs:")
    if failed_ips:
        for ip, count in failed_ips.most_common(10):
            print(f"  - {ip}: {count}")
    else:
        print("  - none")

    print("top targeted users:")
    if failed_users:
        for user, count in failed_users.most_common(10):
            print(f"  - {user}: {count}")
    else:
        print("  - none")

    print("accepted IPs:")
    if accepted_ips:
        for ip, count in accepted_ips.most_common(10):
            print(f"  - {ip}: {count}")
    else:
        print("  - none")

    print("invalid usernames:")
    if invalid:
        for user, count in invalid.most_common(10):
            print(f"  - {user}: {count}")
    else:
        print("  - none")

    print("successful logins from IPs with failures:")
    if suspicious:
        for item in suspicious[:10]:
            print(f"  - {item['user']} from {item['ip']}")
    else:
        print("  - none")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("logfile")
    parser.add_argument("--out")
    args = parser.parse_args()

    with open(args.logfile, "r", errors="ignore") as f:
        lines = f.readlines()

    failed, accepted, invalid_users = parse_lines(lines)

    if args.out:
        with open(args.out, "w") as f:
            from contextlib import redirect_stdout

            with redirect_stdout(f):
                print_report(args.logfile, failed, accepted, invalid_users)
        print(f"report saved to {args.out}")
    else:
        print_report(args.logfile, failed, accepted, invalid_users)


if __name__ == "__main__":
    main()
