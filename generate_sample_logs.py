#!/usr/bin/env python3
"""Generate a synthetic Linux auth.log with normal activity plus simulated attacks.

All IPs are from documentation ranges (RFC 5737) so nothing here is a real host.
Scenarios injected:
  1. SSH brute force            -> 198.51.100.23 hammers one account
  2. Password spraying          -> 203.0.113.77 tries many usernames, few attempts each
  3. Brute force then success   -> 192.0.2.45 guesses the password of 'deploy' (compromise)
"""
import random
import argparse
from datetime import datetime, timedelta

random.seed(7)
HOST = "web-srv-01"
USERS_OK = ["alice", "bob", "deploy", "admin"]
SPRAY_USERS = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "git", "ftp", "user", "guest"]


def line(ts, msg, pid=None):
    pid = pid or random.randint(1000, 30000)
    return f"{ts.strftime('%b %d %H:%M:%S')} {HOST} sshd[{pid}]: {msg}"


def build(start):
    events = []
    t = start

    # --- normal background noise ---
    for _ in range(60):
        t += timedelta(minutes=random.randint(1, 9))
        user = random.choice(USERS_OK)
        ip = f"10.0.0.{random.randint(10, 40)}"
        events.append((t, f"Accepted publickey for {user} from {ip} port {random.randint(40000, 60000)} ssh2"))
        if random.random() < 0.15:  # occasional typo
            events.append((t - timedelta(seconds=20),
                           f"Failed password for {user} from {ip} port {random.randint(40000, 60000)} ssh2"))

    # --- 1. brute force on root ---
    t1 = start + timedelta(hours=2)
    for i in range(45):
        events.append((t1 + timedelta(seconds=i * 2),
                       f"Failed password for root from 198.51.100.23 port {random.randint(30000, 60000)} ssh2"))

    # --- 2. password spraying ---
    t2 = start + timedelta(hours=3, minutes=10)
    for i, u in enumerate(SPRAY_USERS * 2):
        events.append((t2 + timedelta(seconds=i * 15),
                       f"Failed password for invalid user {u} from 203.0.113.77 port {random.randint(30000, 60000)} ssh2"))

    # --- 3. brute force followed by successful login ---
    t3 = start + timedelta(hours=4)
    for i in range(18):
        events.append((t3 + timedelta(seconds=i * 3),
                       f"Failed password for deploy from 192.0.2.45 port {random.randint(30000, 60000)} ssh2"))
    events.append((t3 + timedelta(seconds=60),
                   "Accepted password for deploy from 192.0.2.45 port 51522 ssh2"))

    events.sort(key=lambda e: e[0])
    return [line(ts, msg) for ts, msg in events]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--out", default="sample_auth.log")
    args = ap.parse_args()
    start = datetime(datetime.now().year, 1, 15, 8, 0, 0)
    with open(args.out, "w") as f:
        f.write("\n".join(build(start)) + "\n")
    print(f"[+] Wrote synthetic log to {args.out}")
