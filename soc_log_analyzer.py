#!/usr/bin/env python3
"""
SOC Log Analyzer - detect SSH authentication attacks in Linux auth.log files.

Detections (mapped to MITRE ATT&CK):
  * Brute force            T1110.001  many failures from one IP inside a time window
  * Password spraying      T1110.003  one IP trying many distinct usernames
  * Possible compromise    T1078      successful login from an IP that just brute-forced
  * User enumeration       T1087      attempts against non-existent ("invalid") users

Usage:
  python3 soc_log_analyzer.py -l /var/log/auth.log
  python3 soc_log_analyzer.py -l sample_auth.log -t 10 -w 120 -o report.md --json report.json
"""
import re
import json
import argparse
from collections import defaultdict, deque
from datetime import datetime

FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Failed (?P<method>\w+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>[\d.]+)")


def parse_ts(raw, year):
    return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")


def analyze(path, threshold, window, spray_users, year):
    fails = defaultdict(deque)          # ip -> deque of timestamps (sliding window)
    fail_total = defaultdict(int)
    users_tried = defaultdict(set)
    invalid_users = defaultdict(set)
    first_seen, last_seen = {}, {}
    brute_ips, compromised = {}, []
    stats = {"lines": 0, "failed": 0, "accepted": 0}

    with open(path, errors="replace") as fh:
        for raw in fh:
            stats["lines"] += 1
            m = FAILED.match(raw)
            if m:
                ts, ip, user = parse_ts(m["ts"], year), m["ip"], m["user"]
                stats["failed"] += 1
                fail_total[ip] += 1
                users_tried[ip].add(user)
                if m["invalid"]:
                    invalid_users[ip].add(user)
                first_seen.setdefault(ip, ts)
                last_seen[ip] = ts
                q = fails[ip]
                q.append(ts)
                while (ts - q[0]).total_seconds() > window:
                    q.popleft()
                if len(q) >= threshold and ip not in brute_ips:
                    brute_ips[ip] = ts          # time the threshold was crossed
                continue
            m = ACCEPTED.match(raw)
            if m:
                stats["accepted"] += 1
                ts, ip = parse_ts(m["ts"], year), m["ip"]
                if ip in brute_ips and (ts - brute_ips[ip]).total_seconds() <= 600:
                    compromised.append({"ip": ip, "user": m["user"], "time": ts.isoformat(),
                                        "prior_failures": fail_total[ip]})

    findings = []
    for ip, ts in brute_ips.items():
        findings.append({"type": "Brute force", "severity": "HIGH", "mitre": "T1110.001", "ip": ip,
                         "failures": fail_total[ip], "users_targeted": sorted(users_tried[ip])[:10],
                         "first_seen": first_seen[ip].isoformat(), "last_seen": last_seen[ip].isoformat()})
    for ip, users in users_tried.items():
        if len(users) >= spray_users:
            findings.append({"type": "Password spraying", "severity": "HIGH", "mitre": "T1110.003", "ip": ip,
                             "failures": fail_total[ip], "distinct_users": len(users),
                             "users_targeted": sorted(users)[:10],
                             "first_seen": first_seen[ip].isoformat(), "last_seen": last_seen[ip].isoformat()})
    for ip, users in invalid_users.items():
        if len(users) >= 3:
            findings.append({"type": "User enumeration", "severity": "MEDIUM", "mitre": "T1087", "ip": ip,
                             "invalid_users": len(users)})
    for c in compromised:
        findings.append({"type": "Possible account compromise", "severity": "CRITICAL", "mitre": "T1078",
                         **c})
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: order[f["severity"]])
    return stats, findings


RECS = {
    "Brute force": "Block the source IP at the firewall, enforce key-based SSH auth, deploy fail2ban, enable MFA.",
    "Password spraying": "Block the source IP, enforce lockout and strong password policy, review all targeted accounts.",
    "User enumeration": "Disable password auth for SSH, hide valid user info, monitor the source IP.",
    "Possible account compromise": "ISOLATE the host, disable and reset the account, review sessions, "
                                   "shell history, cron jobs and new SSH keys, then start the IR process.",
}


def write_report(path, log, stats, findings):
    out = ["# SOC Log Analysis Report", "",
           f"- **Log file:** `{log}`",
           f"- **Generated:** {datetime.now():%Y-%m-%d %H:%M}",
           f"- **Lines parsed:** {stats['lines']}  |  **Failed logins:** {stats['failed']}  |  "
           f"**Successful logins:** {stats['accepted']}",
           f"- **Findings:** {len(findings)}", "", "## Findings", ""]
    if not findings:
        out.append("No suspicious authentication activity detected.")
    for i, f in enumerate(findings, 1):
        out += [f"### {i}. [{f['severity']}] {f['type']} - `{f['ip']}` (MITRE {f['mitre']})", ""]
        for k, v in f.items():
            if k not in ("type", "severity", "mitre", "ip"):
                out.append(f"- **{k.replace('_', ' ').title()}:** {v}")
        out += [f"- **Recommended action:** {RECS[f['type']]}", ""]
    iocs = sorted({f["ip"] for f in findings})
    out += ["## Indicators of Compromise (IPs)", ""] + [f"- `{ip}`" for ip in iocs]
    with open(path, "w") as fh:
        fh.write("\n".join(out) + "\n")


def main():
    ap = argparse.ArgumentParser(description="Detect SSH brute force, spraying and compromise in auth.log")
    ap.add_argument("-l", "--log", required=True, help="path to auth.log")
    ap.add_argument("-t", "--threshold", type=int, default=10, help="failures to flag brute force (default 10)")
    ap.add_argument("-w", "--window", type=int, default=120, help="time window in seconds (default 120)")
    ap.add_argument("-s", "--spray-users", type=int, default=5, help="distinct users to flag spraying (default 5)")
    ap.add_argument("-y", "--year", type=int, default=datetime.now().year, help="year of the log (syslog has none)")
    ap.add_argument("-o", "--out", default="report.md", help="markdown report path")
    ap.add_argument("--json", help="optional JSON output path")
    a = ap.parse_args()

    stats, findings = analyze(a.log, a.threshold, a.window, a.spray_users, a.year)
    write_report(a.out, a.log, stats, findings)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump({"stats": stats, "findings": findings}, fh, indent=2)

    print(f"[+] Parsed {stats['lines']} lines | {stats['failed']} failed | {stats['accepted']} accepted")
    for f in findings:
        print(f"[{f['severity']:<8}] {f['type']:<28} {f['ip']:<16} MITRE {f['mitre']}")
    print(f"[+] Report written to {a.out}")


if __name__ == "__main__":
    main()
