# PsExec Lateral Movement over SMB: PCAP Investigation

*Source: [PsExec Hunt](https://cyberdefenders.org/blueteam-ctf-challenges/psexec-hunt/), CyberDefenders (Network Forensics, Easy)*

| | |
|---|---|
| **Category** | Network forensics |
| **Evidence** | `psexec-hunt.pcapng` (40,294 packets, ~10 MB) |
| **Tools** | tshark, capinfos, 7-Zip |
| **Environment** | Google Colab (disposable cloud Linux runtime) |
| **MITRE ATT&CK** | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) SMB/Windows Admin Shares · [T1570](https://attack.mitre.org/techniques/T1570/) Lateral Tool Transfer · [T1569.002](https://attack.mitre.org/techniques/T1569/002/) Service Execution |
| **Date** | December 2026 |

## Summary

An IDS alert reported PsExec-based lateral movement. The packet capture shows the attacker operating from **HR-PC (10.0.0.130)**, the initial foothold. From there, the attacker authenticated over SMB to **SALES-PC (10.0.0.133)** with the account `ssales`, copied the PsExec service binary `PSEXESVC.exe` to the `ADMIN$` share, and used the `IPC$` share for service control and for the named pipes that carry command input and output. The attacker then turned to a second target, **MARKETING-PC (10.0.0.131)**, again from HR-PC.

All lateral movement originates from the same host, so the pattern is a hub (HR-PC reaching out to each target) rather than a chain of hops.

## Scenario and objectives

An IDS flagged suspicious PsExec activity, and a packet capture of the traffic was provided for investigation. The goals:

- Identify the attacker's entry point and the machines they moved to
- Find the account used to authenticate
- Determine how PsExec was deployed and how the attacker communicated with the target

## Environment and setup

The lab archive was never extracted on the local machine. It was uploaded unopened to a Google Colab notebook, a disposable cloud Linux runtime, and all analysis was done there. Lines starting with `!` in a Colab cell run as shell commands.

```bash
!apt-get -qq install -y tshark p7zip-full sleuthkit > /dev/null
!pip -q install volatility3
```

Only tshark (command-line Wireshark) and 7-Zip were needed here. Sleuth Kit and Volatility 3 are part of the same setup cell, reused for disk and memory labs. Colab runtimes are temporary, so this cell is re-run at the start of every session.

```bash
!7z x 143-psexec-hunt.zip -p<lab password> -olab
!ls -R lab
```

The archive extracted cleanly to `lab/temp_extract_dir/psexec-hunt.pcapng`.

![Colab cells: tool installation, extraction and file listing](images/01-setup-extraction.png)

## Investigation

### 1. Capture triage: what is in the PCAP?

First, a broad overview: capture metadata, which protocols are present, and which hosts talk to each other.

```bash
!capinfos lab/temp_extract_dir/psexec-hunt.pcapng
!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -qz io,phs
!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -qz conv,ip
```

**Findings.** The capture holds 40,294 packets. Almost all traffic is SMB2 (37,686 frames). The protocol hierarchy also shows DCE/RPC with **svcctl** (142 frames). svcctl is the remote interface of the Windows Service Control Manager, which is how PsExec creates and starts its service on a remote host, so it is a strong PsExec indicator.

![capinfos output and the top of the protocol hierarchy](images/02-capinfos-protocol-hierarchy.png)

The IPv4 conversation table shows only two substantial, two-way conversations. Everything else is gateway, broadcast or multicast noise.

| Conversation | Frames | Bytes | Start (s) | Duration (s) |
|---|---|---|---|---|
| 10.0.0.130 ↔ 10.0.0.133 | 38,284 | 6,946 kB | 283.4 | 238.2 |
| 10.0.0.130 ↔ 10.0.0.131 | 1,755 | 1,701 kB | 534.4 | 32.2 |

10.0.0.130 is the common end of both conversations. It contacts 10.0.0.133 first and 10.0.0.131 about four minutes later. That made 10.0.0.130 the prime suspect for the attacker's machine, to be confirmed by checking traffic direction.

![svcctl in the protocol hierarchy and the IPv4 conversation table](images/03-svcctl-conversations.png)

### 2. Identifying the attacker host and the account used

In NTLM authentication (used by SMB), only the client sends the AUTHENTICATE message (NTLMSSP type 3). Listing every type 3 message shows who is logging in to whom, with which account.

```bash
!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -Y "ntlmssp.messagetype == 3" -T fields \
  -e frame.number -e ip.src -e ip.dst -e ntlmssp.auth.username \
  -e ntlmssp.auth.domain -e ntlmssp.auth.hostname
```

**Findings.** Every AUTHENTICATE message comes from **10.0.0.130**, which confirms it as the attacker-controlled machine. The hostname field reads **HR-PC** on every row. This field is the client's own name, so HR-PC is the name of 10.0.0.130 itself, not of a target. Accounts tried against 10.0.0.133 were `ssales` (frame 132), `IEUser` and several anonymous (NULL) sessions. Against 10.0.0.131 they were `jdoe`, `IEUser` and NULL sessions.

![NTLM AUTHENTICATE messages, all originating from 10.0.0.130 (HR-PC)](images/04-ntlm-authenticate.png)

Two questions remained: what is the first target called, and which login actually succeeded? A target's name is in the server's CHALLENGE message (NTLMSSP type 2), where the server describes itself. Login success is shown by the status code in the SMB2 Session Setup response.

```bash
!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -Y "ntlmssp.messagetype == 2 && ip.src == 10.0.0.133" -V \
  | grep -i "NetBIOS Computer Name" | sort -u

!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -Y "smb2.cmd == 1 && smb2.flags.response == 1 && ip.src == 10.0.0.133" \
  -T fields -e frame.number -e smb2.nt_status | head -20
```

**Findings.** 10.0.0.133 identifies itself as **SALES-PC**. The Session Setup response in frame 133, right after the `ssales` authentication in frame 132, has status `0x00000000` (STATUS_SUCCESS), so the `ssales` login succeeded. The NULL-session attempts were rejected with `0xC0000022` (STATUS_ACCESS_DENIED).

![SALES-PC name from the NTLM CHALLENGE, and SMB2 Session Setup status codes](images/05-sales-pc-session-status.png)

| Status code | Meaning | Interpretation |
|---|---|---|
| `0xC0000016` | STATUS_MORE_PROCESSING_REQUIRED | Normal mid-handshake reply, not a failure |
| `0x00000000` | STATUS_SUCCESS | Login accepted (frame 133, `ssales`) |
| `0xC0000022` | STATUS_ACCESS_DENIED | Login rejected (NULL sessions) |

### 3. PsExec activity on SALES-PC

With the session established, the next step was to list which shares the attacker connected to (SMB2 Tree Connect, command 3) and which files or pipes were opened (SMB2 Create, command 5) on 10.0.0.133.

```bash
!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -Y "smb2.cmd == 3 && ip.dst == 10.0.0.133" \
  -T fields -e frame.number -e smb2.tree

!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -Y "smb2.cmd == 5 && ip.dst == 10.0.0.133" \
  -T fields -e frame.number -e smb2.filename | head -40
```

**Findings.**

- **`ADMIN$`** (frame 138) is the hidden administrative share mapped to `C:\Windows`. PsExec copies its service binary here, so this is the installation share.
- **`PSEXESVC.exe`** (frame 144, again at 537, 545 and 38472) is the PsExec service executable written to the target.
- **`IPC$`** (frame 134) is the inter-process communication share used for named pipes. It carries the svcctl service-control calls, the `PSEXESVC` control pipe (frame 371) and the per-session pipes `PSEXESVC-HR-PC-7980-stdin`, `-stdout` and `-stderr` (frames 499–511), which relay the attacker's commands and their output.
- The `PSEXEC-HR-PC-1C6C5D14.key` files embed the client hostname HR-PC, which independently confirms where PsExec was launched from.

![Shares connected on SALES-PC and files/pipes created](images/06-shares-and-pipes.png)

### 4. Second lateral movement target

The second conversation (10.0.0.130 ↔ 10.0.0.131, starting at 534 s, authentication from frame 38515 onward) was resolved to a hostname with the same CHALLENGE technique.

```bash
!tshark -r lab/temp_extract_dir/psexec-hunt.pcapng -Y "ntlmssp.messagetype == 2 && ip.src == 10.0.0.131" -V \
  | grep -i "NetBIOS Computer Name" | sort -u
```

**Findings.** 10.0.0.131 identifies itself as **MARKETING-PC**. Authentication attempts against it used the accounts `jdoe` and `IEUser` plus NULL sessions, all from HR-PC.

![NTLM CHALLENGE from 10.0.0.131 reveals the hostname MARKETING-PC](images/07-marketing-pc.png)

## Attack timeline

Times are seconds from the start of the capture. Frame numbers refer to the PCAP.

| Time (s) | Frame(s) | Event |
|---|---|---|
| 283.4 | — | HR-PC (10.0.0.130) opens an SMB session to SALES-PC (10.0.0.133) |
| | 132–133 | NTLM login as `ssales` succeeds (STATUS_SUCCESS) |
| | 134 | Connects to `IPC$` on SALES-PC |
| | 138 | Connects to `ADMIN$` on SALES-PC |
| | 144 | Writes `PSEXESVC.exe` to `ADMIN$` (`C:\Windows`) |
| | — | Service created and started through svcctl over `IPC$` (inferred, see Limitations) |
| | 371–511 | Opens the PSEXESVC control pipe and the stdin/stdout/stderr pipes: interactive remote execution as SYSTEM |
| | 38470–38480 | Reconnects to `ADMIN$` and touches `PSEXESVC.exe` again |
| 534.4 | 38515+ | HR-PC begins authenticating to MARKETING-PC (10.0.0.131) with `jdoe`, `IEUser` and NULL sessions |

## Key commands and filters

| # | Command | Purpose |
|---|---|---|
| 1 | `tshark -r <pcap> -qz io,phs`<br>`tshark -r <pcap> -qz conv,ip` | Triage: protocols present (svcctl stands out) and who talks to whom, when, and how much |
| 2 | `tshark -r <pcap> -Y "ntlmssp.messagetype == 3" -T fields -e frame.number -e ip.src -e ip.dst -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.auth.hostname` | Every NTLM login: client IP, target IP, account and client hostname |
| 3 | `tshark -r <pcap> -Y "ntlmssp.messagetype == 2 && ip.src == <target>" -V \| grep -i "NetBIOS Computer Name" \| sort -u` | A server's hostname from its own NTLM CHALLENGE |
| 4 | `tshark -r <pcap> -Y "smb2.cmd == 1 && smb2.flags.response == 1 && ip.src == <target>" -T fields -e frame.number -e smb2.nt_status` | Which SMB logins succeeded (`0x00000000`) or were denied |
| 5 | `tshark -r <pcap> -Y "smb2.cmd == 3 && ip.dst == <target>" -T fields -e frame.number -e smb2.tree`<br>`tshark -r <pcap> -Y "smb2.cmd == 5 && ip.dst == <target>" -T fields -e frame.number -e smb2.filename` | Shares connected and files/pipes opened: reveals `PSEXESVC.exe`, `ADMIN$`, `IPC$` and the stdin/stdout/stderr pipes |

**Wireshark display filter equivalents:**

| Filter | Shows |
|---|---|
| `ntlmssp.messagetype == 3` | Logins (who, as whom, from where) |
| `ntlmssp.messagetype == 2` | Server challenges (target hostnames) |
| `smb2.cmd == 3` | Tree connects (shares) |
| `smb2.filename contains "PSEXESVC"` | PsExec binary and pipes |
| `svcctl` | Remote service creation and start |

## Lesson learned

**Establish direction before naming hosts.** The hostname inside an NTLM AUTHENTICATE message (`ntlmssp.auth.hostname`) is the client's own name, not the machine being logged in to. During the investigation, HR-PC was at first taken as the pivot target. Checking who sends each NTLM message (only the client sends AUTHENTICATE, and only the server sends CHALLENGE) showed that HR-PC is the attacker's foothold and that the target names come from the server's CHALLENGE. In practice: first work out which side is the client and which is the server, then read hostnames from the message that the machine in question sent about itself.

## Detection opportunities

- **Network:** SMB writes of `PSEXESVC.exe` (or any `.exe`) to `ADMIN$`, followed by svcctl RPC calls (CreateService / StartService) over `IPC$` from a workstation.
- **Network:** Named pipes matching `PSEXESVC-<host>-<pid>-stdin/stdout/stderr`.
- **Host:** Windows System log Event ID 7045 (a new service was installed) naming PSEXESVC on the target, and Security log Event ID 4624 logon type 3 (network) for the account used.
- **Behavioural:** One workstation authenticating to several peer workstations within minutes, using different accounts, is unusual and points to lateral movement.

## Limitations

- The svcctl service-creation step is inferred from the protocol hierarchy (142 svcctl frames) and standard PsExec behaviour. The individual CreateService / StartService calls were not listed in this analysis. They can be confirmed with `tshark -r <pcap> -Y svcctl`.
- The share used for each file was inferred from the order of operations and PsExec's known behaviour. It can be proven per request with the SMB2 tree ID field (`smb2.tid`).
- Whether the `jdoe` login to MARKETING-PC succeeded was not verified. Only the targeting of that host is confirmed.
