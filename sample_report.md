# SOC Log Analysis Report

- **Log file:** `../sample_output/sample_auth.log`
- **Generated:** 2026-12-12 15:36
- **Lines parsed:** 154  |  **Failed logins:** 93  |  **Successful logins:** 61
- **Findings:** 5

## Findings

### 1. [CRITICAL] Possible account compromise - `192.0.2.45` (MITRE T1078)

- **User:** deploy
- **Time:** 2026-01-15T12:01:00
- **Prior Failures:** 18
- **Recommended action:** ISOLATE the host, disable and reset the account, review sessions, shell history, cron jobs and new SSH keys, then start the IR process.

### 2. [HIGH] Brute force - `198.51.100.23` (MITRE T1110.001)

- **Failures:** 45
- **Users Targeted:** ['root']
- **First Seen:** 2026-01-15T10:00:00
- **Last Seen:** 2026-01-15T10:01:28
- **Recommended action:** Block the source IP at the firewall, enforce key-based SSH auth, deploy fail2ban, enable MFA.

### 3. [HIGH] Brute force - `192.0.2.45` (MITRE T1110.001)

- **Failures:** 18
- **Users Targeted:** ['deploy']
- **First Seen:** 2026-01-15T12:00:00
- **Last Seen:** 2026-01-15T12:00:51
- **Recommended action:** Block the source IP at the firewall, enforce key-based SSH auth, deploy fail2ban, enable MFA.

### 4. [HIGH] Password spraying - `203.0.113.77` (MITRE T1110.003)

- **Failures:** 20
- **Distinct Users:** 10
- **Users Targeted:** ['admin', 'ftp', 'git', 'guest', 'oracle', 'postgres', 'root', 'test', 'ubuntu', 'user']
- **First Seen:** 2026-01-15T11:10:00
- **Last Seen:** 2026-01-15T11:14:45
- **Recommended action:** Block the source IP, enforce lockout and strong password policy, review all targeted accounts.

### 5. [MEDIUM] User enumeration - `203.0.113.77` (MITRE T1087)

- **Invalid Users:** 10
- **Recommended action:** Disable password auth for SSH, hide valid user info, monitor the source IP.

## Indicators of Compromise (IPs)

- `192.0.2.45`
- `198.51.100.23`
- `203.0.113.77`
