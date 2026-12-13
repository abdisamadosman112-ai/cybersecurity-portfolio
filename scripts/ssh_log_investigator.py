#!/usr/bin/env python3
"""
ssh_log_investigator.py

A beginner-friendly tool for reading Linux SSH authentication logs and
reporting failed login attempts: which IP addresses tried, how often, which
usernames they guessed, and when the activity happened.

This is a *defensive* / blue-team learning tool. It only reads a log file you
give it. It makes no network connections and changes nothing on your system.

Typical use on Kali / Debian / Ubuntu:

    sudo python3 ssh_log_investigator.py /var/log/auth.log

Or on a saved copy of a log:

    python3 ssh_log_investigator.py samples/auth.log

See README.md in this folder for how to safely generate your own test data
against your OWN lab machine.
"""

import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

# --- What a failed-login line looks like -----------------------------------
#
# sshd writes lines like these to the auth log:
#
#   May 12 10:14:22 kali sshd[1337]: Failed password for root from 10.0.0.5 port 50422 ssh2
#   May 12 10:14:25 kali sshd[1337]: Failed password for invalid user admin from 10.0.0.5 port 50488 ssh2
#
# The regex below pulls out the pieces we care about: the timestamp, the
# username, and the source IP address.

FAILED_LINE = re.compile(
    r"""^
    (?P<timestamp>\w{3}\s+\d+\s[\d:]{8})      # e.g. "May 12 10:14:22"
    \s.*?sshd\[\d+\]:\s
    Failed\spassword\sfor\s
    (?:invalid\suser\s)?                       # optional, for unknown users
    (?P<user>\S+)\s
    from\s(?P<ip>\d{1,3}(?:\.\d{1,3}){3})       # IPv4 source address
    """,
    re.VERBOSE,
)

# "Accepted password" tells us a login actually succeeded. Worth flagging if it
# comes from an IP that also failed a lot (possible successful brute force).
ACCEPTED_LINE = re.compile(
    r"""^
    (?P<timestamp>\w{3}\s+\d+\s[\d:]{8})
    \s.*?sshd\[\d+\]:\s
    Accepted\s(?:password|publickey)\sfor\s
    (?P<user>\S+)\s
    from\s(?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    """,
    re.VERBOSE,
)


def parse_timestamp(raw):
    """Turn 'May 12 10:14:22' into a datetime.

    Syslog lines carry no year, so we assume the current year. That is fine for
    a lab; just be aware of it if you analyse logs that span a New Year.
    """
    year = datetime.now().year
    try:
        # Feed the year in explicitly so Python doesn't guess (and warn).
        return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def analyse(lines):
    """Walk every log line once and collect what we need."""
    failures_by_ip = Counter()          # ip -> number of failed attempts
    users_by_ip = defaultdict(Counter)  # ip -> {username: count}
    times_by_ip = defaultdict(list)     # ip -> [datetime, ...]
    successes = []                      # list of (timestamp, user, ip)
    total_failures = 0

    for line in lines:
        m = FAILED_LINE.match(line)
        if m:
            ip = m.group("ip")
            user = m.group("user")
            failures_by_ip[ip] += 1
            users_by_ip[ip][user] += 1
            ts = parse_timestamp(m.group("timestamp"))
            if ts:
                times_by_ip[ip].append(ts)
            total_failures += 1
            continue

        m = ACCEPTED_LINE.match(line)
        if m:
            successes.append(
                (m.group("timestamp"), m.group("user"), m.group("ip"))
            )

    return {
        "failures_by_ip": failures_by_ip,
        "users_by_ip": users_by_ip,
        "times_by_ip": times_by_ip,
        "successes": successes,
        "total_failures": total_failures,
    }


def time_window(times):
    """Return a human string for the first and last attempt from one IP."""
    if not times:
        return "unknown time"
    first, last = min(times), max(times)
    if first == last:
        return first.strftime("%b %d %H:%M:%S")
    span = last - first
    return (
        f"{first.strftime('%b %d %H:%M:%S')} -> "
        f"{last.strftime('%b %d %H:%M:%S')} "
        f"(over {int(span.total_seconds())}s)"
    )


def print_report(data, top, brute_threshold):
    failures_by_ip = data["failures_by_ip"]

    print("=" * 64)
    print("SSH LOG INVESTIGATION REPORT")
    print("=" * 64)
    print(f"Total failed login attempts seen: {data['total_failures']}")
    print(f"Distinct source IPs with failures: {len(failures_by_ip)}")
    print()

    if not failures_by_ip:
        print("No failed SSH logins found in this log. Nothing to report.")
        return

    print(f"Top {top} source IPs by failed attempts")
    print("-" * 64)
    for ip, count in failures_by_ip.most_common(top):
        flag = "  <-- possible brute force" if count >= brute_threshold else ""
        print(f"{ip:<18} {count:>5} failed attempts{flag}")
        window = time_window(data["times_by_ip"].get(ip, []))
        print(f"{'':<18} when: {window}")
        top_users = ", ".join(
            f"{u} ({c})" for u, c in data["users_by_ip"][ip].most_common(5)
        )
        print(f"{'':<18} usernames tried: {top_users}")
        print()

    # Correlate: did any IP that failed a lot also succeed?
    suspicious = []
    for ts, user, ip in data["successes"]:
        if failures_by_ip.get(ip, 0) >= brute_threshold:
            suspicious.append((ts, user, ip))

    if suspicious:
        print("!" * 64)
        print("WARNING: successful login(s) from an IP with many failures.")
        print("This can mean a brute-force attack eventually guessed a password.")
        print("!" * 64)
        for ts, user, ip in suspicious:
            print(f"  {ts}  user '{user}' logged in from {ip} "
                  f"({failures_by_ip[ip]} earlier failures)")
        print()

    print("Next steps for a blue team:")
    print("  - Block or rate-limit the noisy IPs (firewall, fail2ban).")
    print("  - Disable password auth; use SSH keys only.")
    print("  - Never expose SSH to the internet without need; use a VPN/bastion.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Report failed SSH logins from a Linux auth log."
    )
    parser.add_argument(
        "logfile",
        help="Path to the auth log (e.g. /var/log/auth.log or a saved copy).",
    )
    parser.add_argument(
        "--top", type=int, default=10,
        help="How many top offending IPs to show (default: 10).",
    )
    parser.add_argument(
        "--brute-threshold", type=int, default=5,
        help="Failures from one IP to flag as a possible brute force "
             "(default: 5).",
    )
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"Error: permission denied reading {args.logfile}. "
              f"Try 'sudo'.", file=sys.stderr)
        return 1

    data = analyse(lines)
    print_report(data, top=args.top, brute_threshold=args.brute_threshold)
    return 0


if __name__ == "__main__":
    sys.exit(main())
