# KQL Hunt Queries

## Contents
1. [Windows DFIR](#1-windows-dfir)
2. [Linux DFIR](#2-linux-dfir)
3. [Network Hunting – Zeek](#3-network-hunting--zeek)
4. [Network Hunting – Suricata](#4-network-hunting--suricata)
5. [Web Application & Authentication](#5-web-application--authentication)
6. [Cross-Platform Investigation](#6-cross-platform-investigation)

---

---

## 1. Windows DFIR

### Authentication & Privilege Escalation

| KQL Query | What It Does |
| :--- | :--- |
| `event.code : (4624 OR 4625 OR 4648) AND NOT user.name : (*SYSTEM* OR *$)` | Finds non-system logon successes (4624), failures (4625), and explicit credential logons (4648). |

* **Discover Columns:** `@timestamp`, `source.ip`, `host.name`, `user.name`, `event.code`, `winlog.event_data.LogonType`, `message`

| KQL Query | What It Does |
| :--- | :--- |
| `event.code : 4624 AND winlog.event_data.LogonType : (3 OR 10)` | Filters for Network (Type 3) and RDP (Type 10) logons to spot lateral movement. |

* **Discover Columns:** `@timestamp`, `source.ip`, `host.name`, `user.name`, `winlog.event_data.LogonType`, `winlog.event_data.WorkstationName`, `message`

| KQL Query | What It Does |
| :--- | :--- |
| `event.code : (4720 OR 4722 OR 4732 OR 4728)` | Tracks account creation (4720), enablement (4722), and admin/privileged group additions (4732/4728). |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `winlog.event_data.TargetUserName`, `winlog.event_data.TargetSid`, `event.code`, `message`

### Execution & Obfuscation
| KQL Query | What It Does |
| :--- | :--- |
| `process.name : (cmd.exe OR powershell.exe OR pwsh.exe OR wscript.exe OR cscript.exe OR mshta.exe OR rundll32.exe OR regsvr32.exe OR certutil.exe OR bitsadmin.exe OR wmic.exe)` | Flags shells and Living-off-the-Land Binaries (LOLBins) often abused for execution or download staging. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.parent.name`, `process.name`, `process.command_line`, `process.pid`

| KQL Query | What It Does |
| :--- | :--- |
| `process.command_line : (*-enc* OR *-EncodedCommand* OR *FromBase64String* OR *Invoke-Expression* OR *IEX* OR *downloadstring* OR *bypass*)` | Detects encoded, obfuscated, or download-and-execute script commands. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.parent.name`, `process.name`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `process.parent.name : (winword.exe OR excel.exe OR outlook.exe OR powerpnt.exe OR w3wp.exe) AND process.name : (cmd.exe OR powershell.exe OR wscript.exe OR mshta.exe)` | Catches suspicious parent-to-child spawns (office apps or web servers launching shells/scripts). |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.parent.name`, `process.parent.pid`, `process.name`, `process.command_line`

### Persistence, Credential Access & Evasion
| KQL Query | What It Does |
| :--- | :--- |
| `event.code : (4698 OR 7045) OR registry.path : (*CurrentVersion\\Run* OR *CurrentVersion\\RunOnce*)` | Finds scheduled task creation (4698), service installs (7045), and Startup Run-key persistence. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `event.code`, `process.name`, `registry.path`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `event.code : 10 AND process.target.name : "lsass.exe" AND NOT process.name : ("svchost.exe" OR "csrss.exe" OR "wmiprvse.exe" OR "MsMpEng.exe")` | Uses Sysmon Event ID 10 to flag non-standard processes accessing `lsass.exe` memory. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `process.pid`, `process.target.name`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `event.code : (1102 OR 104)` | Detects Security (1102) or System (104) event log clearing. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `event.code`, `process.name`, `message`

### File Drops
| KQL Query | What It Does |
| :--- | :--- |
| `file.path : (*\\Users\\*\\AppData\\* OR *\\Windows\\Temp\\* OR *\\ProgramData\\*) AND file.name : (*.exe OR *.ps1 OR *.vbs OR *.bat OR *.hta OR *.dll)` | Finds executable or script payloads dropped in common user or temp staging paths. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `file.path`, `file.name`, `file.hash.sha256`, `process.name`

---

## 2. Linux DFIR

### Authentication & Sudo
| KQL Query | What It Does |
| :--- | :--- |
| `message : (*sshd* AND (*Failed password* OR *Accepted password* OR *Accepted publickey* OR *Invalid user*)) OR process.name : (sudo OR su OR doas)` | Tracks SSH login attempts/failures and privilege escalation via `sudo`, `su`, or `doas`. |

* **Discover Columns:** `@timestamp`, `source.ip`, `host.name`, `user.name`, `process.name`, `process.command_line`, `message`

| KQL Query | What It Does |
| :--- | :--- |
| `file.path : ("/etc/sudoers" OR "/etc/passwd" OR "/etc/shadow" OR "/etc/group") OR process.name : (useradd OR adduser OR usermod OR passwd OR chpasswd)` | Catches edits to critical auth/sudo files or user/password administration commands. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `file.path`, `process.command_line`

### Execution, Reverse Shells & Downloaders
| KQL Query | What It Does |
| :--- | :--- |
| `process.name : (sh OR bash OR dash OR zsh OR ksh) AND process.command_line : (*-c* OR *curl* OR *wget* OR *nc* OR *ncat* OR *socat* OR *python* OR *perl* OR *base64*)` | Flags shells running inline commands (`-c`) with network tools, interpreters, or base64. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.parent.name`, `process.name`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `process.name : (curl OR wget OR fetch OR ftp OR scp OR rsync OR nc OR ncat OR socat OR python3 OR python OR perl OR php OR ruby)` | Surfaces downloaders, transfer tools, netcat/socat, and scripting interpreters. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.parent.name`, `process.name`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `process.command_line : (*base64* OR *| sh* OR *| bash* OR */dev/tcp/* OR */dev/udp/* OR *mkfifo* OR *chmod +x* OR *chmod 777*)` | Detects reverse shell indicators (`/dev/tcp`, `mkfifo`, pipe-to-shell) and chmod changes. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.parent.name`, `process.name`, `process.command_line`

### Persistence, Staging & Tampering
| KQL Query | What It Does |
| :--- | :--- |
| `file.path : (/etc/cron* OR /var/spool/cron* OR /etc/systemd/system/* OR */.ssh/authorized_keys OR /etc/ld.so.preload)` | Monitors cron jobs, systemd units, SSH authorized keys, and dynamic linker preloads. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `file.path`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `process.executable : (/tmp/* OR /var/tmp/* OR /dev/shm/* OR /run/*) OR file.path : (/tmp/* OR /var/tmp/* OR /dev/shm/*)` | Finds execution or file activity in volatile/staging directories (`/tmp`, `/var/tmp`, `/dev/shm`). |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.executable`, `file.path`, `file.name`, `process.command_line`

| KQL Query | What It Does |
| :--- | :--- |
| `process.command_line : (*history -c* OR *>/var/log/* OR *shred* OR *rm -rf /var/log*)` | Catches shell history clearing, log truncation, or log deletion/wiping. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `process.command_line`, `message`

---

## 3. Network Hunting – Zeek

### DNS & Tunneling
| KQL Query | What It Does |
| :--- | :--- |
| `dns.question.name : * AND NOT dns.question.type : (PTR OR AAAA)` | Filters DNS queries while excluding noisy `PTR` and `AAAA` records. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `dns.question.type`, `dns.question.name`

| KQL Query | What It Does |
| :--- | :--- |
| `dns.question.type : (TXT OR NULL OR CNAME) AND NOT dns.question.name : (*google* OR *microsoft* OR *cloudflare* OR *akamaized*)` | Hunts anomalous `TXT`/`NULL`/`CNAME` lookups outside common major vendors for DNS tunneling. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `dns.question.type`, `dns.question.name`

### HTTP & File Exfil
| KQL Query | What It Does |
| :--- | :--- |
| `http.request.body.content : * OR user_agent.original : (*curl* OR *wget* OR *python* OR *powershell* OR *nmap* OR *sqlmap* OR *gobuster* OR *nikto*)` | Identifies HTTP requests with bodies or CLI/scanner/scripting user agents. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `http.request.method`, `url.original`, `http.response.status_code`, `user_agent.original`

| KQL Query | What It Does |
| :--- | :--- |
| `http.request.method : (PUT OR DELETE OR PROPFIND OR MKCOL OR TRACE) OR http.response.status_code : (401 OR 403 OR 404 OR 500)` | Highlights unusual HTTP methods and auth/error/not-found response codes. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `http.request.method`, `url.original`, `http.response.status_code`, `user_agent.original`

| KQL Query | What It Does |
| :--- | :--- |
| `file.mime_type : (*executable* OR *x-dosexec* OR *x-msdownload* OR *x-sh* OR *x-shellscript* OR *zip* OR *gzip*)` | Spots transferred executables, scripts, and compressed archives. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `file.name`, `file.mime_type`, `file.hash.sha256`

### Connections & SSH
| KQL Query | What It Does |
| :--- | :--- |
| `network.direction : (egress OR outbound) AND NOT destination.ip : (10.0.0.0/8 OR 172.16.0.0/12 OR 192.168.0.0/16) AND NOT destination.port : (80 OR 443 OR 53)` | Finds outbound traffic to external IPs on non-standard ports (outside RFC1918 and 80/443/53). |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `destination.port`, `network.protocol`, `network.bytes`

| KQL Query | What It Does |
| :--- | :--- |
| `destination.port : 22 OR ssh.client.version : *` | Filters SSH connections and SSH client banner versions. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `destination.port`, `ssh.client.version`

---

## 4. Network Hunting – Suricata

| KQL Query | What It Does |
| :--- | :--- |
| `event.module : suricata AND alert.severity : (1 OR 2)` | Filters Suricata alerts to High (1) and Medium (2) severity. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `destination.port`, `alert.severity`, `rule.name`

| KQL Query | What It Does |
| :--- | :--- |
| `event.module : suricata AND rule.name : (*ET* OR *SURICATA* OR *Shell* OR *Scan* OR *SQL* OR *Trojan* OR *Exfil* OR *Auth*)` | Hunts signatures matching common exploit, shell, scan, SQLi, trojan, or exfil keywords. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `destination.port`, `alert.severity`, `rule.name`

| KQL Query | What It Does |
| :--- | :--- |
| `(source.ip : "<SRC_IP>" OR destination.ip : "<DST_IP>") AND @timestamp >= "<START_ISO>" AND @timestamp <= "<END_ISO>"` | Pivots around specific source/destination IPs within a defined UTC time window. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `destination.port`, `event.module`, `rule.name`, `message`

---

## 5. Web Application & Authentication

### Web Attacks & Exploitation
| KQL Query | What It Does |
| :--- | :--- |
| `url.original : (*../* OR *%2e%2e* OR */etc/passwd* OR */proc/self* OR *.env* OR *.git* OR *wp-config.php*)` | Catches path traversal, LFI/RFI, and probes for `.env`, `.git`, `wp-config.php`, or `/etc/passwd`. |

* **Discover Columns:** `@timestamp`, `source.ip`, `http.request.method`, `url.original`, `http.response.status_code`, `user_agent.original`

| KQL Query | What It Does |
| :--- | :--- |
| `url.query : (*cmd=* OR *exec=* OR *shell=* OR *whoami* OR *id* OR *base64* OR *union+select* OR *sleep(*)` | Detects command execution parameters, SQLi payloads, or web shell query strings. |

* **Discover Columns:** `@timestamp`, `source.ip`, `http.request.method`, `url.path`, `url.query`, `http.response.status_code`, `user_agent.original`

| KQL Query | What It Does |
| :--- | :--- |
| `http.response.status_code : (200 OR 301 OR 302 OR 403 OR 404 OR 500) AND url.path : (*.php OR *.jsp OR *.asp* OR *.cgi OR *.bak OR *.zip)` | Tracks hits/probes against dynamic scripts, backups, and archives across status codes. |

* **Discover Columns:** `@timestamp`, `source.ip`, `http.request.method`, `url.path`, `http.response.status_code`, `user_agent.original`

### Auth & IP Pivots
| KQL Query | What It Does |
| :--- | :--- |
| `message : (*authentication failure* OR *Failed password* OR *Accepted password* OR *invalid user* OR *session opened* OR *sudo*)` | Searches raw auth/syslog messages for login failures/successes, invalid users, sessions, and `sudo`. |

* **Discover Columns:** `@timestamp`, `host.name`, `source.ip`, `user.name`, `process.name`, `message`

| KQL Query | What It Does |
| :--- | :--- |
| `(source.ip : "<ATTACKER_IP>" OR client.ip : "<ATTACKER_IP>")` | Pivots across web/network logs for all traffic from a suspect IP. |

* **Discover Columns:** `@timestamp`, `source.ip`, `destination.ip`, `destination.port`, `url.original`, `http.response.status_code`, `message`

---

## 6. Cross-Platform Investigation

| KQL Query | What It Does |
| :--- | :--- |
| `host.name : "<TARGET_HOST>" AND @timestamp >= "2026-11-30T00:00:00Z" AND @timestamp <= "2026-11-30T23:59:59Z"` | Locks investigation scope to one host and an exact UTC time range. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `process.command_line`, `message`

| KQL Query | What It Does |
| :--- | :--- |
| `user.name : "<SUSPECT_USER>" OR process.user.name : "<SUSPECT_USER>"` | Pivots across logs for actions tied to a specific user account. |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `process.command_line`, `source.ip`

| KQL Query | What It Does |
| :--- | :--- |
| `source.ip : "<IP_OR_CIDR>" OR destination.ip : "<IP_OR_CIDR>" OR dns.question.name : *<DOMAIN>* OR file.hash.sha256 : "<SHA256>" OR file.hash.md5 : "<MD5>"` | Hunts an IOC (IP/CIDR, domain, SHA256, or MD5) across fields. |

* **Discover Columns:** `@timestamp`, `host.name`, `source.ip`, `destination.ip`, `dns.question.name`, `file.path`, `file.hash.sha256`, `message`

| KQL Query | What It Does |
| :--- | :--- |
| `message : (*CTF* OR *flag{* OR *secret* OR *password* OR *token*)` | Broad keyword sweep for flag formats or sensitive strings in `message` (narrow by time/host next). |

* **Discover Columns:** `@timestamp`, `host.name`, `user.name`, `process.name`, `message`
