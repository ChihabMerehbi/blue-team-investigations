# Lockdown: IIS Web Shell over SMB to AgentTesla, Network, Memory and Malware Investigation

*Source: [Lockdown](https://cyberdefenders.org/blueteam-ctf-challenges/lockdown/), CyberDefenders (Network Forensics, Easy)*

| | |
|---|---|
| **Category** | Network forensics, memory forensics, malware analysis |
| **Evidence** | `capture.pcapng` (6,359 packets, 3.8 MB), `memdump.mem` (4.5 GB), `updatenow.exe` (588 KB) |
| **Tools** | tshark, capinfos, 7-Zip, Volatility 3, file, sha256sum, objdump, strings, UPX, VirusTotal, MalwareBazaar |
| **Environment** | Google Colab (disposable cloud Linux runtime) |
| **MITRE ATT&CK** | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery · [T1135](https://attack.mitre.org/techniques/T1135/) Network Share Discovery · [T1021.002](https://attack.mitre.org/techniques/T1021/002/) SMB/Windows Admin Shares · [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell · [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port · [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Startup Folder · [T1027.002](https://attack.mitre.org/techniques/T1027/002/) Software Packing · [T1071.003](https://attack.mitre.org/techniques/T1071/003/) Mail Protocols |
| **Date** | December 2026 |

## Summary

On 10 September 2024 a Windows Server 2019 machine running the IIS web server (**10.0.2.15**) was compromised from **10.0.2.4**. Three pieces of evidence were analysed: a 25-minute network capture, a memory image taken about six minutes later, and a program recovered from the disk.

The attacker first scanned the server with **Nmap** and found the web service and Windows file sharing open. They connected to the shared folder `\\10.0.2.15\Documents`, which is also published by the web server, and uploaded a web shell named **shell.aspx**. Opening that file in a browser made the server run it. Twelve seconds later the server itself opened a connection back to the attacker on port **4443** (a reverse shell), which stayed active until the capture ended and carried 2.3 MB towards the server.

The memory image confirms the same connection from the other side: it belongs to **w3wp.exe (PID 4332)**, the IIS worker process. That process also started **updatenow.exe** from the Windows Startup folder, where programs run again each time a user logs on.

updatenow.exe is packed with **UPX** and contains a compiled AutoIt script. Threat-intelligence sources identify it as **AgentTesla**, malware that steals passwords, and sandbox runs show it contacting **cp8nl.hyperhost.ua** by email protocol (SMTP, port 587). That contact does not appear in the capture, because the malware started in the same second as the last captured packet.

Weaknesses that made the attack possible: file sharing was reachable by the attacker, the share accepted uploads, the web server ran whatever was placed in that folder, the server could open outgoing connections freely, and the web server process could start a program placed in the Startup folder.

## Scenario and objectives

A SOC detected suspicious outbound traffic from a public-facing IIS server, suggesting a web-shell drop and covert connections to an unknown host. Three artefacts were provided: a packet capture of the initial traffic, a full memory image of the server, and a malware sample recovered from disk. The goals:

- Reconstruct how the attacker found and entered the server
- Identify the processes, implant and persistence on the server
- Identify the malware, its packing, its family and its command-and-control server

## Environment and setup

The lab archive was not opened on the local machine. All analysis was done in a Google Colab notebook, a disposable cloud Linux runtime. Lines starting with `!` in a Colab cell run as shell commands. The malware was only read, hashed and unpacked, never executed.

```bash
!apt-get -qq install -y tshark p7zip-full binutils > /dev/null
!pip -q install volatility3
!tshark -v | head -1
!vol -h | head -5
```

TShark 4.2.2 (network analysis) and Volatility 3 version 2.28.2 (memory analysis) installed correctly. The "Running as user root" message is a standard notice in Colab and appears before every tshark result.

![Tool installation: TShark 4.2.2 and Volatility 3 Framework 2.28.2](images/01-tool-install.png)

The archive is 1.7 GB, so it was placed unopened in Google Drive and copied to Colab. Drive was disconnected before the extraction, so that the malware was never unpacked while the notebook had access to personal files.

```python
from google.colab import drive
drive.mount('/content/drive')
!cp /content/drive/MyDrive/269-lockdown.zip /content/
drive.flush_and_unmount()
!ls -lh /content/269-lockdown.zip
!7z x /content/269-lockdown.zip -p'<lab password>' -o/content/lab -y
!find /content/lab -type f -exec ls -lh {} \;
```

The archive extracted without errors into three files: `capture.pcapng` (network), `memdump.mem` (memory) and `updatenow.exe` (malware sample).

![Archive copied from Drive, Drive disconnected, and the three evidence files extracted](images/02-evidence-extraction.png)

## Part 1: Network capture

### 1. Capture triage: what is in the PCAP?

First, the big picture: capture metadata, which protocols are present, and which hosts talk to each other.

```python
P = '/content/lab/capture.pcapng'
```
```bash
!capinfos "{P}"
!tshark -r "{P}" -qz io,phs
!tshark -r "{P}" -qz conv,ip
```

**Findings.** The capture holds 6,359 packets recorded on 10 September 2024 from 05:43:10 to 06:08:23 UTC (1,512.7 seconds). It was recorded on a machine running Windows Server 2019, which fits the IIS server in the scenario.

The protocol list shows web traffic (http, 68 frames), Windows file sharing (smb2, 492 frames) and a large amount of TCP data that tshark could not assign to any known protocol (data, 1,675 frames, 2.28 MB). The last item is later explained by the reverse shell in section 5.

In the conversation table, 10.0.2.15 appears in all 16 rows, which identifies it as the machine where the capture was made: the server. 10.0.2.4 appears in only one row, but that row holds 6,007 of the 6,359 packets (94%), and it sent about 19 times more data than it received (3,468 kB against 184 kB). It became the main suspect, still to be proven.

![capinfos metadata: 6,359 packets, start and end times, Windows Server 2019](images/03-capinfos.png)

![End of capinfos and start of the protocol hierarchy (tls, http, smb2, srvsvc)](images/04-capinfos-protocol-hierarchy.png)

![Rest of the protocol hierarchy, including 1,675 frames of unidentified TCP data, and start of the conversations](images/05-protocol-hierarchy-data.png)

![Complete IPv4 conversation table: 10.0.2.4 and 10.0.2.15 exchange 6,007 frames](images/06-conversations.png)

### 2. The port scan

Every TCP connection begins with a SYN packet. Counting only the opening SYNs shows who starts connections, and listing them with their time and port shows how.

```bash
!tshark -r "{P}" -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src -e ip.dst | sort | uniq -c | sort -rn
!tshark -r "{P}" -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport | grep "10.0.2.4" | head -25
```

**Findings.** 10.0.2.4 made **1,075 connection attempts** to the server; no other pair of machines has more than 2. The first 25 attempts reach 25 different ports in 22 milliseconds (78.0826 to 78.1047 s), which no person could do by hand. This is an automated port scan, and its source is **10.0.2.4**.

One line in the count goes the other way: a single connection from the server to 10.0.2.4. A server normally answers its clients inside the connections they open, so opening one towards the machine that has just scanned it is unusual. This lead is followed in section 5.

![Opening SYN packets: 1,075 attempts from 10.0.2.4, and the first of them by time and destination port](images/07-syn-counts.png)

![Rest of the list, ending at 78.1047 s with port 139](images/08-syn-scan-ports.png)

### 3. Open ports and web enumeration

The next step was to see what the scan found. A SYN/ACK reply means that a port is open. The web requests from 10.0.2.4 were listed with their User-Agent, the text in which a web client names itself.

```bash
!tshark -r "{P}" -Y "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==10.0.2.15" -T fields -e tcp.srcport | sort -n | uniq -c
!tshark -r "{P}" -Y "http.request && ip.src==10.0.2.4" -T fields -e frame.time_relative -e http.request.method -e http.request.uri -e http.user_agent
```

**Findings.** Four ports accepted connections:

| Port | Service | Accepted connections |
|---|---|---|
| 80 | HTTP (the IIS website) | 29 |
| 135 | RPC endpoint mapper | 1 |
| 139 | NetBIOS session service | 3 |
| 445 | SMB (Windows file sharing) | 44 |

Between 94.4 and 100.2 seconds there are 22 web requests whose User-Agent reads "Nmap Scripting Engine". The tool is therefore **Nmap**. A User-Agent can be faked, but the behaviour agrees with it: 22 requests in six seconds, uncommon methods such as PROPFIND and OPTIONS, guesses at typical files (`/robots.txt`, `/.git/HEAD`) and one path that contains the tool's own name (`/nmaplowercheck1725947084`).

From 119.5 seconds the User-Agent changes to Firefox 115 on Linux, which suggests that a person has taken over from the tool. This visitor opens the home page, then `/Documents/` twice, and at 389.5 seconds `/Documents/shell.aspx`. The name suggests a web shell: a page that lets its owner run commands on the server.

![Open ports 80, 135, 139 and 445, then the requests made by the Nmap Scripting Engine](images/09-open-ports-nmap-requests.png)

![Rest of the requests, ending with the Firefox visits to /Documents/ and /Documents/shell.aspx](images/10-firefox-shell-aspx.png)

### 4. The shared folder and the web shell

To find out how shell.aspx reached the server, the file-sharing traffic was examined. SMB command 3 is "Tree Connect", the request to open a share.

```bash
!tshark -r "{P}" -Y "smb2.cmd==3" -T fields -e frame.number -e frame.time_relative -e ip.src -e smb2.tree -e smb2.nt_status
```

**Findings.** The attacker opened `\\10.0.2.15\IPC$` and, 7 milliseconds after that second IPC$ request, **`\\10.0.2.15\Documents`** (frames 2672 and 2678). The status `0x00000000` after each request means that the server accepted it. IPC$ is a built-in channel for talking to Windows services; Documents is a real folder.

![Tree Connect requests to \\10.0.2.15\IPC$ and \\10.0.2.15\Documents, all accepted (the lines at the top are the end of the previous output)](images/11-smb-tree-connect.png)

IPC$ was opened twice, 22.5 seconds apart. The next cell shows why, and what was done inside the Documents share: srvsvc is the service that lists shares, SMB command 5 opens or creates a file, and command 9 writes to one.

```bash
!tshark -r "{P}" -Y "srvsvc"
!tshark -r "{P}" -Y "smb2.cmd==5 && ip.src==10.0.2.4" -T fields -e frame.number -e frame.time_relative -e smb2.filename
!tshark -r "{P}" -Y "smb2.cmd==9 && ip.src==10.0.2.4"
```

**Findings.** On the first visit the attacker sent NetShareEnumAll, which asks the server for a list of its shares. On the second visit they opened `information.txt` (there is no write to it, so it was probably only read) and then `shell.aspx`. The only write request in the capture is for **shell.aspx**: 1,015,024 bytes at 342.6 seconds (frame 3505).

The same file name was written through the Documents share at 342.6 s and requested from the website as `/Documents/shell.aspx` at 389.5 s. The share and the web folder are therefore the same place: anything uploaded to it could be run by the web server.

![Listing of the shares (NetShareEnumAll), files opened by the attacker, and the write of shell.aspx (1,015,024 bytes)](images/12-share-enum-file-write.png)

### 5. The reverse shell

The single connection from the server to the attacker, noticed in section 2, was then isolated.

```bash
!tshark -r "{P}" -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==10.0.2.15 && ip.dst==10.0.2.4" -T fields -e frame.number -e frame.time_relative -e tcp.dstport -e tcp.stream
```

**Findings.** At 401.5 seconds, 12 seconds after shell.aspx was opened, the server connected to 10.0.2.4 on port **4443** (frame 3585). This is how a reverse shell works: instead of the attacker connecting in, the victim connects out, because firewalls usually filter incoming traffic more strictly than outgoing traffic.

![The only connection opened by the server towards the attacker: frame 3585, port 4443, TCP stream 1081](images/13-reverse-shell-syn.png)

The volume and the content of this connection were checked next.

```bash
!tshark -r "{P}" -qz "conv,tcp,tcp.stream==1081"
!tshark -r "{P}" -qz "follow,tcp,ascii,1081" | cut -c1-200 | head -60
```

**Findings.** The connection lasted 1,111 seconds, until the last packet of the capture. The attacker sent 2,279 kB to the server and received only 53 kB, about 43 times less. This direction points to files or tools being delivered to the server rather than data being stolen from it. The indented numbers are the sizes of messages sent by the attacker: after a few short exchanges they become a series of 1,460-byte blocks, the usual size of a full packet in a large transfer.

The content is not readable text, so it is encoded, encrypted or compressed, and the individual commands could not be recovered. The updatenow.exe file may have been delivered this way, but the capture does not prove it.

![Volume and duration of the port 4443 connection, then the first short messages in both directions](images/14-port-4443-volume.png)

![The attacker starts sending 1,460-byte blocks; the content is unreadable](images/15-port-4443-blocks.png)

![End of the 60 lines displayed; the part cut off on the right is the same unreadable data](images/16-port-4443-end.png)

## Part 2: Memory image

### 6. Identifying the system

The investigation then moved from the network to the server's memory. The first Volatility command reads basic information about the system, including the address where the Windows kernel is loaded.

```python
M = '/content/lab/memdump.mem'
```
```bash
!vol -q -f "{M}" windows.info
```

**Findings.** The kernel base address is **`0xf80079213000`**. Build 17763 and the product type NtProductServer match the Windows Server 2019 seen in the capture. The system time is 06:14:13 UTC, so memory was copied 5 minutes 50 seconds after the last captured packet.

![windows.info: Kernel Base 0xf80079213000, build 17763, system time 2024-09-10 06:14:13 UTC](images/17-windows-info.png)

### 7. Process tree: the implant and its parent

The process tree shows every running program and which program started it. The `cut` command keeps five columns: process ID, parent process ID, name, start time and path. The number of asterisks shows the depth in the tree.

```bash
!vol -q -f "{M}" windows.pstree | cut -f1,2,3,9,13
```

**Findings.** One branch stands out in the first part of the output:

```
svchost.exe (2452)  05:30:04
> w3wp.exe (4332)   05:44:45
> updatenow.exe (900)  06:08:23  C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe
```

w3wp.exe is the IIS worker process, the program that runs web pages. It started at 05:44:45, the same second as the first Nmap web request. A web server has no normal reason to start a program, yet it started updatenow.exe from **`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe`**. Windows runs everything in this folder whenever any user logs on, so the malware survives a restart. The name imitates a software update.

shell.aspx does not appear in the list because it is not a program of its own: it is a page that runs inside w3wp.exe.

The end of the output holds two more notable processes. **FTK Imager.exe** (06:09:42) is a forensic tool and is most likely how the memory was copied. **RegSvcs.exe** (PID 4200, 05:34:26) is a genuine Microsoft program, but its parent is no longer listed and it started before the capture began. It is examined in section 8.

![System processes and the branch svchost.exe > w3wp.exe (4332) > updatenow.exe (900) in the Startup folder](images/18-pstree-w3wp-updatenow.png)

![Other Windows services; no further child of w3wp.exe](images/19-pstree-services.png)

![Services continued, from MsMpEng.exe (Windows Defender) to the logon processes](images/20-pstree-services-2.png)

![End of the tree: explorer.exe, FTK Imager.exe and RegSvcs.exe (4200)](images/21-pstree-end-regsvcs.png)

The tree shows who started the implant. The list of network connections kept in memory shows who owned the reverse shell.

```bash
!vol -q -f "{M}" windows.netscan | grep -E "Offset|4443|w3wp|updatenow|RegSvcs"
```

**Findings.** The connection 10.0.2.15:49688 to 10.0.2.4:4443, created at 05:49:51 UTC, belongs to **w3wp.exe, PID 4332**. The local port 49688 and the time are the same as in the capture (section 5), so the network and the memory evidence describe the same connection. The state CLOSED means that it ended before the memory was copied. No connection was found for updatenow.exe or RegSvcs.exe, which does not prove that they never made one.

![windows.netscan: the port 4443 connection is owned by w3wp.exe, PID 4332](images/22-netscan-w3wp-4443.png)

### 8. An additional finding: RegSvcs.exe

This check goes beyond the main intrusion path. It reads the command lines of the implant and of the unexplained RegSvcs.exe process.

```bash
!vol -q -f "{M}" windows.cmdline --pid 900 4200
```

**Findings.** The command line of RegSvcs.exe is not its own path but that of another file: `C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.exe`. This is again a Startup folder, this time of the user "admin". The sandbox results in section 10 show the same pattern: updatenow.exe starts RegSvcs.exe with its own path as the command line, in order to hide behind a trusted Microsoft program.

RegSvcs.exe started at 05:34:26, two minutes after the desktop session began and nine minutes before the capture starts. The probable explanation is that the server already had a similar infection that runs at logon. This is inferred: update.exe is not part of the evidence, so its nature and origin could not be verified. In a real incident it would have to be collected and analysed.

![windows.cmdline: RegSvcs.exe (4200) carries the path of update.exe in the admin user's Startup folder](images/23-cmdline-regsvcs.png)

## Part 3: Malware sample

### 9. Packing

updatenow.exe was examined without running it: its fingerprint (SHA-256), its type, its internal sections and its first readable strings.

```python
X = '/content/lab/updatenow.exe'
```
```bash
!sha256sum "{X}"
!file "{X}"
!objdump -h "{X}"
!strings "{X}" | head -20
```

**Findings.** The file is a 32-bit Windows program with SHA-256 `c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f`. Three signs agree that it is packed with **UPX**: `file` reports "UPX compressed", two of its sections are named UPX0 and UPX1, and the marker "UPX!" appears in the strings. A packer compresses a program so that its real content cannot be read directly. UPX is a legitimate tool, so its presence alone does not prove malice.

![SHA-256, file type, sections UPX0 and UPX1, and the first strings](images/24-static-upx.png)

![Rest of the 20 strings: after the UPX! marker they are unreadable, because the content is compressed](images/25-static-strings.png)

Because UPX is reversible, the original program could be restored and searched for internet addresses.

```bash
!apt-get -qq install -y upx-ucl > /dev/null
!upx -d -o /content/lab/unpacked.exe "{X}"
!ls -lh /content/lab/*.exe
!(strings -a /content/lab/unpacked.exe; strings -a -el /content/lab/unpacked.exe) | grep -iE "http|smtp|ftp|autoit|\.com|\.net|\.org" | sort -u | head -40
```

**Findings.** UPX restored the file from 602,112 to 1,084,928 bytes, which confirms the packer. The result is a compiled AutoIt script ("This is a third-party compiled AutoIt script"). AutoIt is a legitimate automation language that malware authors use as a wrapper. The HTTP and FTP names are functions that every AutoIt program contains, not proof that they are used. No server address was found, because the attacker's script is stored in encoded form inside the program. The address had to come from threat intelligence.

![UPX restores the program (602,112 to 1,084,928 bytes) and the first AutoIt strings appear](images/26-upx-unpack-strings.png)

![Rest of the strings, ending with "This is a third-party compiled AutoIt script"](images/27-autoit-strings.png)

### 10. Threat intelligence: C2 server and malware family

The SHA-256 was searched on VirusTotal. Only the hash was looked up; the file was not uploaded. VirusTotal also holds the results of automatic sandboxes, isolated machines in which the same file has already been run and observed.

**Findings: detection.** 55 of 69 security vendors flag the file as malicious, and two sandboxes (Zenbox and C2AE) classify it as a stealer. The rules it triggered include "Suspicious Outbound SMTP Connections" and access to Windows password storage. The names given by vendors vary, because many of them describe only the AutoIt wrapper:

| Name | Given by (examples) | Meaning |
|---|---|---|
| AgentTesla | Microsoft, AliCloud | The password stealer itself |
| Nymeria, AutoIt | BitDefender, GData, DrWeb | The AutoIt wrapper around the payload |
| FormBook | Fortinet, TrendMicro, Antiy-AVL | A different stealer family; fits the observed behaviour less well |

![VirusTotal Detection tab: 55/69 vendors, tag upx, and the first matching rules](images/28-vt-detection-1.png)

![Further rules, sandbox verdicts (STEALER) and the popular threat label](images/29-vt-detection-2.png)

![Vendor results A to L, including AliCloud: AgentTesla](images/30-vt-detection-3.png)

![Vendor results M to Z, including Microsoft: Trojan:Win32/AgentTesla.SKAV](images/31-vt-detection-4.png)

![Vendors that did not detect the file or could not process it](images/32-vt-detection-5.png)

**Findings: contacted servers.** The Relations tab lists six domains contacted by the sample. Five belong to Microsoft and Sectigo services and have no detections. The only one flagged as malicious (4 of 92) is cp8nl.hyperhost.ua.

![VirusTotal Relations tab: contacted URLs and the first contacted domains; only cp8nl.hyperhost.ua is flagged](images/33-vt-relations-domains.png)

![Remaining domains and the contacted IP addresses, including 185.174.175.187 in Ukraine](images/34-vt-relations-ips.png)

The Behavior tab shows how it was contacted: SMTP Communications: cp8nl.hyperhost.ua, over TCP to 185.174.175.187 on port 587, the port used for sending email. The addresses `smtp://cp8nl.hyperhost.ua` and `smtp://cp8nl.hyperhost.ua:587` were also found in the memory of the sandboxes. The C2 host is therefore **cp8nl.hyperhost.ua**.

![VirusTotal Behavior tab: SMTP and DNS contact with cp8nl.hyperhost.ua, port 587](images/35-vt-behavior-smtp.png)

![The same address recovered from sandbox memory (Memory Pattern Urls)](images/36-vt-behavior-memory-urls.png)

The registry keys opened by the sample show what it looks for: saved sessions of the file-transfer programs CoreFTP and WinSCP, the remote-access programs RealVNC, TightVNC and TigerVNC, and email accounts in Foxmail and Outlook, including the values IMAP Password and POP3 Password. Reading stored credentials is typical of AgentTesla.

![Registry keys opened: CoreFTP, WinSCP, RealVNC, Foxmail and Outlook profiles](images/37-vt-registry-1.png)

![Registry keys opened: Outlook IMAP and POP3 passwords, TigerVNC and TightVNC](images/38-vt-registry-2.png)

The process tree from the sandboxes shows the sample starting RegSvcs.exe, in one case with the path of the sample as its command line. This is the behaviour used in section 8 to interpret PID 4200.

![Sandbox process tree: start of the tree, mostly normal Windows services](images/39-vt-process-tree-1.png)

![Sandbox process tree: the sample starts RegSvcs.exe (PIDs 3852 and 3928)](images/40-vt-process-tree-regsvcs.png)

The family is **AgentTesla**. Three elements support it: the names given by Microsoft and AliCloud; the behaviour, which is stealing stored passwords and communicating by SMTP; and MalwareBazaar, a public malware database, which lists this hash under the signature AgentTesla and first saw it on 3 September 2024, one week before the attack.

## Indicators of compromise

| Type | Value | Role |
|---|---|---|
| IP | `10.0.2.4` | Attacker host (internal lab address) |
| File | `shell.aspx` (1,015,024 bytes) in the Documents share | Web shell |
| Port | `10.0.2.4:4443` | Reverse shell listener |
| File | `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe` | Implant (persistence) |
| SHA-256 | `c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f` | updatenow.exe (AgentTesla, UPX-packed AutoIt) |
| Domain | `cp8nl.hyperhost.ua` | C2 / exfiltration over SMTP (port 587) |
| IP | `185.174.175.187` | C2 address seen in sandboxes (may be shared hosting) |
| File | `C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.exe` | Possible earlier infection (not available for analysis) |

## Attack timeline

All times are UTC on 10 September 2024. Times from the capture were calculated by adding the packet time to the start of the capture (05:43:10.456).

| Time (UTC) | Stage | Event | Source |
|---|---|---|---|
| 05:34:26 | Possible earlier infection | RegSvcs.exe (4200) runs with the path of update.exe in the admin Startup folder (origin inferred) | Memory |
| 05:44:28 | Discovery (T1046) | 10.0.2.4 begins the port scan of the server | Capture |
| 05:44:44 to 05:44:50 | Discovery (T1046) | Nmap scripts test the website. IIS starts w3wp.exe (4332) at 05:44:45 | Capture, memory |
| 05:47:11 | Discovery (T1135) | The attacker lists the shares (NetShareEnumAll) | Capture |
| 05:47:33 | Lateral Movement (T1021.002) | Documents share opened; information.txt opened 11 seconds later | Capture |
| 05:48:53 | Persistence (T1505.003) | Web shell shell.aspx written to the share | Capture |
| 05:49:39 | Execution | shell.aspx requested through the website and run by w3wp.exe | Capture |
| 05:49:51 | Command and Control (T1571) | The server connects to 10.0.2.4:4443; 2.3 MB sent to it until the capture ends | Capture, memory |
| 06:08:23 | Persistence (T1547.001) | w3wp.exe starts updatenow.exe from the Startup folder. Last captured packet in the same second | Memory, capture |
| after 06:08:23 | Command and Control (T1071.003) | AgentTesla contacts cp8nl.hyperhost.ua by SMTP (seen in sandboxes only, not on this server) | Threat intelligence |
| 06:09:42 to 06:14:13 | Response | FTK Imager is started and the memory is copied | Memory |

## Key commands and filters

`{P}` is the capture and `{M}` is the memory image.

| # | Command | Purpose |
|---|---|---|
| 1 | `tshark -r "{P}" -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e ip.src -e ip.dst \| sort \| uniq -c \| sort -rn` | Counts who opens connections to whom: revealed the scan and the single connection back to the attacker |
| 2 | `tshark -r "{P}" -Y "http.request && ip.src==10.0.2.4" -T fields -e frame.time_relative -e http.request.method -e http.request.uri -e http.user_agent` | Lists the attacker's web requests: revealed Nmap and shell.aspx |
| 3 | `tshark -r "{P}" -Y "smb2.cmd==9 && ip.src==10.0.2.4"` | Shows files written over SMB: proved the upload of shell.aspx |
| 4 | `vol -q -f "{M}" windows.pstree \| cut -f1,2,3,9,13` | Shows each process, its parent and its path: revealed w3wp.exe starting updatenow.exe |
| 5 | `vol -q -f "{M}" windows.netscan \| grep -E "Offset\|4443\|w3wp\|updatenow\|RegSvcs"` | Links the port 4443 connection to w3wp.exe |

**Wireshark equivalents:**

| Filter | Shows |
|---|---|
| `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 10.0.2.4` | The scan |
| `http.user_agent contains "Nmap"` | The web enumeration |
| `smb2.cmd == 3` and `smb2.cmd == 9` | Shares opened and files written |
| `tcp.port == 4443`, then Follow > TCP Stream | The reverse shell |

## Lesson learned

**One source of evidence shows only part of an incident; the sources have to be joined.** The capture proved the upload of shell.aspx and the connection on port 4443, but it could not say which program on the server owned that connection. The memory image gave the owner (w3wp.exe) and revealed the implant, but nothing about how the attacker came in, and shell.aspx did not even appear in the process list. The malware sample contained no readable server address, so that part came only from threat intelligence.

What made the story reliable was a detail present in two sources at once: the same local port (49688) and the same time (05:49:51) in both the capture and the memory. Converting packet times to UTC was the small step that made this comparison possible.

## Weaknesses exploited and how to fix them

| Stage | Weakness | Defense |
|---|---|---|
| Scan | Any port of the server could be probed | Firewall that exposes only the web port; alert when one address tries many ports in a short time |
| File share | SMB was reachable by the attacker and the share accepted uploads | Block port 445 from untrusted networks; require authentication and give write access only to those who need it |
| Web shell | The upload folder was inside the website and its scripts were executed | Keep shares outside the web root; disable script execution in upload folders; monitor for new .aspx files |
| Reverse shell | The server could open connections to any address and port | Block outgoing traffic by default and allow only known destinations |
| Implant | The web worker process could start a program from the common Startup folder | Run IIS with a low-privilege account; application control (AppLocker or WDAC); alert on new files in Startup folders |
| Data theft | A web server was free to send email directly | Allow SMTP (25, 465, 587) only to the company mail server |

## Detection opportunities

- **Network:** more than a thousand connection attempts from one address; "Nmap Scripting Engine" in web logs; an .aspx file written over SMB; the web server opening a long connection to a client that has just contacted it.
- **Host:** w3wp.exe starting any unexpected program or owning outgoing connections; new files in a Startup folder; RegSvcs.exe whose command line is the path of another program.
- **Threat intelligence:** the SHA-256 of updatenow.exe, cp8nl.hyperhost.ua and 185.174.175.187 can be searched for in other systems. The IP address may be shared hosting, so it should be checked before it is blocked.

## Limitations

- The C2 domain and the malware family come from VirusTotal, its sandboxes and MalwareBazaar. No contact with cp8nl.hyperhost.ua was observed on this server.
- The port 4443 traffic was not readable, so the attacker's commands are unknown. That it is a reverse shell follows from its timing, its direction and its owner (w3wp.exe).
- How updatenow.exe arrived is not proven. It may have been sent through the port 4443 connection, which carried enough data for it.
- The earlier infection (update.exe) is an inference from one command line. The file itself was not available.
- The sample was not run during this analysis. Its behaviour is described from existing sandbox reports.
- How the attacker was allowed to open the shares (a guest account, weak credentials or stolen ones) was not examined.
