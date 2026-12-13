# SOC Detection Lab: Threat Detection, Monitoring and Incident Response

A home Security Operations Center (SOC) lab built around the **Wazuh SIEM**. It simulates real attacks against
Linux and Windows machines, detects them with custom rules, investigates the alerts like a Tier 1 analyst, and
documents each one as a formal incident report. It also includes a **Python log analyzer** that detects SSH attacks
straight from raw logs and maps every finding to **MITRE ATT&CK**.

**Skills demonstrated:** SIEM deployment and tuning, log analysis, detection engineering, MITRE ATT&CK mapping,
threat intelligence enrichment, incident response (NIST lifecycle), Python automation, Linux and Windows telemetry.

---

## 1. Architecture

```
                     +----------------------+
                     |  Wazuh Server        |   Manager + Indexer + Dashboard
                     |  Ubuntu 22.04        |   (alerts, rules, dashboards)
                     +----------^-----------+
                                |  agent logs (1514/tcp)
          +---------------------+----------------------+
          |                                            |
+---------+----------+                      +----------+---------+
| Linux victim       |                      | Windows victim     |
| Ubuntu + SSH + web |                      | Win 10/11 + Sysmon |
| Wazuh agent        |                      | Wazuh agent        |
+---------^----------+                      +----------^---------+
          |            attacks (lab only)              |
          +-------------------+------------------------+
                              |
                    +---------+---------+
                    | Kali Linux        |  Hydra, Nmap, etc.
                    | (attacker)        |
                    +-------------------+
```

All VMs run on **one host-only / internal network** in VirtualBox or VMware (for example `192.168.56.0/24`),
isolated from the internet and from your real network.

| VM | OS | RAM | Role |
|---|---|---|---|
| wazuh-server | Ubuntu 22.04 | 4-6 GB | SIEM |
| linux-victim | Ubuntu 22.04 | 1-2 GB | SSH + Apache target, Wazuh agent |
| win-victim | Windows 10/11 | 4 GB | Sysmon + Wazuh agent |
| kali-attacker | Kali Linux | 2 GB | Attack simulation |

> **Ethics and legality:** only attack machines that you own inside your isolated lab. Never run these
> techniques against any system you do not have written permission to test.

---

## 2. Setup

### 2.1 Install Wazuh (all-in-one)
On the `wazuh-server` VM (check the Wazuh docs for the current version number in the URL):
```bash
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```
Save the admin password printed at the end, then open `https://<wazuh-server-ip>` in a browser.

### 2.2 Deploy agents
Dashboard > **Agents > Deploy new agent**: choose the OS, enter the server IP, copy the generated command and run it
on each victim VM.
```bash
sudo systemctl enable --now wazuh-agent      # Linux
```
Confirm both agents show **Active** in the dashboard.

### 2.3 Windows telemetry with Sysmon
1. Install Sysmon with a community config (for example SwiftOnSecurity's `sysmonconfig.xml`):
   `sysmon64.exe -accepteula -i sysmonconfig.xml`
2. In the agent's `C:\Program Files (x86)\ossec-agent\ossec.conf`, add:
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
3. Restart the agent: `Restart-Service wazuh`

### 2.4 Load the custom rules
```bash
sudo nano /var/ossec/etc/rules/local_rules.xml     # paste in local_rules.xml
sudo systemctl restart wazuh-manager
sudo /var/ossec/bin/wazuh-logtest                  # verify the rules fire
```

---

## 3. Attack Scenarios and Detection

Run each attack from **kali-attacker** against your own victim VMs, then investigate in Wazuh.

| # | Scenario | Example command (lab only) | What to look for | MITRE |
|---|---|---|---|---|
| 1 | SSH brute force | `hydra -l root -P wordlist.txt ssh://<linux-victim>` | Rule 100100, then 5760 events | T1110.001 |
| 2 | Brute force then login | Put a weak password on a test user, repeat #1 | Rule **100101** (critical) | T1078 |
| 3 | Port scan | `nmap -sS -sV -p- <linux-victim>` | Firewall/IDS logs, many connections from one IP | T1046 |
| 4 | Windows logon failures | Repeated bad RDP logons | Event 4625, rule 100110 | T1110 |
| 5 | New local user | `net user labtest P@ssw0rd1! /add` (on Windows VM) | Event 4720 | T1136.001 |
| 6 | Log tampering | Clear Security log in a test VM | Event 1102 | T1070.001 |
| 7 | File integrity | Edit `/etc/passwd` copy / watched folder | Wazuh FIM alert (rule 550/554) | T1565 |

For each scenario, take screenshots of the alert and write an incident report using
`incident_report_template.md`.

---

## 4. Python Log Analyzer

Standalone tool that reads a Linux `auth.log` and flags attacks without needing a SIEM.

| Detection | Logic | MITRE |
|---|---|---|
| Brute force | `N` failures from one IP inside a sliding time window | T1110.001 |
| Password spraying | One IP tries many distinct usernames | T1110.003 |
| User enumeration | Many attempts on non-existent users | T1087 |
| Possible compromise | Successful login right after brute force from the same IP | T1078 |

```bash
python3 generate_sample_logs.py -o sample_auth.log          # synthetic data (RFC 5737 IPs)
python3 soc_log_analyzer.py -l sample_auth.log -o report.md --json report.json
python3 soc_log_analyzer.py -l /var/log/auth.log -t 10 -w 120   # real logs (needs read access)
```
Options: `-t` threshold, `-w` window in seconds, `-s` distinct users for spraying, `-y` year of the log.
A sample output is in `sample_report.md` (and `sample_report.json`).

**Sample result:**
```
[CRITICAL] Possible account compromise  192.0.2.45       MITRE T1078
[HIGH    ] Brute force                  198.51.100.23    MITRE T1110.001
[HIGH    ] Password spraying            203.0.113.77     MITRE T1110.003
[MEDIUM  ] User enumeration             203.0.113.77     MITRE T1087
```

---

## 5. Investigation Playbook (Tier 1 workflow)

1. **Triage:** open the alert, note rule ID, severity, agent, source IP and user.
2. **Enrich:** check the IP on AbuseIPDB and VirusTotal, and look at Shodan for exposed services.
3. **Scope:** search Wazuh for all events from that IP and user (`data.srcip: <ip>`). Did a success follow the failures?
4. **Classify:** true positive or false positive, and document why.
5. **Contain:** block the IP, disable or reset the account, isolate the host if compromise is suspected.
6. **Eradicate and recover:** check cron jobs, SSH `authorized_keys`, new users and services; restore if needed.
7. **Report:** complete the incident report, map to MITRE ATT&CK, list IOCs and lessons learned.

---

## 6. Dashboards and Hardening (extra credit)

- Build a Wazuh dashboard: alerts over time, top source IPs, top targeted users, MITRE tactics.
- Configure **fail2ban** or Wazuh **active response** to auto-block brute-force IPs, then re-run the attack and show
  the before/after difference.
- Disable SSH password authentication and show that the attack no longer succeeds.

---

## 7. Results (fill in after you run the lab)

| Metric | Result |
|---|---|
| Attack scenarios simulated | |
| Scenarios detected by custom rules | |
| Mean time to detect | |
| False positives tuned out | |
| Incident reports written | |

---

## 8. Repository Structure
```
soc-detection-lab/
|-- README.md
|-- requirements.txt                 (stdlib only)
|-- soc_log_analyzer.py              detection tool
|-- generate_sample_logs.py          synthetic log generator
|-- local_rules.xml                  custom Wazuh rules
|-- incident_report_template.md
|-- sample_auth.log                  example log
|-- sample_report.md                 example analyzer report
`-- sample_report.json               example JSON output
```
(Optional: add a `screenshots/` folder with your Wazuh alerts and dashboards.)

## 9. Tools and Technologies
Wazuh, Sysmon, VirtualBox/VMware, Kali Linux, Hydra, Nmap, Wireshark, Python 3, MITRE ATT&CK,
VirusTotal, AbuseIPDB, Linux auth logs, Windows Event Logs.

## 10. Future Improvements
Add Suricata IDS feeding Wazuh, automate IP enrichment through the VirusTotal API, forward alerts to Slack or email,
add a Windows Event Log (`.evtx`) parser, and integrate TheHive for case management.

---
*Author: Santhosh S | Cybersecurity Analyst | For educational use in an isolated lab only.*
