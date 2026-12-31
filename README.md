<div align="center">

# 🏢 Active Directory & IIS Lab

**A complete Windows Server domain, built, secured and checked by PowerShell scripts.**

[![tests](https://github.com/Yassinewex/Active-Directory-IIS-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/Active-Directory-IIS-Lab/actions/workflows/tests.yml)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2022%20%7C%202025-0078D4)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1-5391FE)
![Active Directory](https://img.shields.io/badge/Active%20Directory-lab.local-1F6FEB)
![IIS](https://img.shields.io/badge/IIS-HTTPS-2EA44F)

<img src="docs/images/lab.svg" alt="People belong to role groups, role groups belong to resource groups, and only resource groups open the file share and the intranet" width="900">

[Build it](#-build-it) · [Screenshots](#-screenshots) · [Security](#-security) · [Tests](#-tests) · [The original lab](docs/ORIGINAL_LAB.md)

</div>

---

## 📌 Overview
This lab sets up the network of a small company on one Windows Server: a domain, users and groups, a file share, an internal website, and the security settings that protect them.

It started as a [lab done by hand](docs/ORIGINAL_LAB.md), one command at a time. It is now a set of scripts that you can read, run again without breaking anything, and check with one command.

| | What you get |
|---|---|
| 👥 **Directory** | Domain `lab.local`, organizational units, role and resource groups, users created from a CSV file |
| 📂 **File share** | Encrypted, access through groups only, folders you cannot open stay hidden |
| 🌐 **Intranet** | IIS over HTTPS, Windows sign-in, open to one group |
| 🔐 **Security** | Password and lockout policy, security GPO, detailed audit, limited rights for the helpdesk |
| ✅ **Health check** | `Test-Lab.ps1` checks 29 points and writes an HTML report |
| 🛡️ **SOC link** | Security events exported for my [SOC platform](https://github.com/Yassinewex/SOC) |

---

## 🚀 Build it

**You need** a virtual machine with a new installation of Windows Server 2022 or 2025. Use a lab machine, never a server that is already in service.

**1.** Copy this repository to the server and open **PowerShell as administrator** in its folder.

**2.** Look at [`config/lab.psd1`](config/lab.psd1): domain name, server name, network, groups. All settings are there.

**3.** Run the scripts in order. The first one restarts the server: run it again after each restart, until it says that the server is a domain controller. The second one shows each user's first password, once.

```powershell
Set-ExecutionPolicy -Scope Process Bypass

.\scripts\01-Install-DomainController.ps1 -ConfigureNetwork
.\scripts\02-New-DirectoryStructure.ps1 | Format-Table
.\scripts\03-Set-FileShare.ps1
.\scripts\04-Deploy-WebSite.ps1
.\scripts\05-Set-SecurityBaseline.ps1
```

**4.** Check the result:

```powershell
.\scripts\Test-Lab.ps1
```

Add `-WhatIf` to any of the five scripts to see what it would do without changing anything.

### Try it as a user
Join a second computer to `lab.local`, using the server as its DNS server, then sign in:

| User | Role | Project files | Intranet |
|---|---|---|---|
| `testuser`, `ltazi`, `kbennani` | Project member | Read and edit | Yes |
| `aidrissi` | Project manager | Read only | Yes |
| `ohaddad` | Helpdesk | No access | Yes, and can reset project users' passwords |

The people are fictional. The certificate is self-signed, so the browser shows a warning until you trust it.

---

## 📸 Screenshots

**The intranet, served by IIS to a member of the group**

<img src="docs/images/intranet.png" alt="Intranet home page with the address of the project files, the password rules and the helpdesk" width="860">

**The health report** (from the automated tests, which cover the share, web and server security parts)

<img src="docs/images/lab-report.png" alt="Health report: 15 of 15 checks passed" width="860">

---

## 🔐 Security

| Risk | Protection |
|---|---|
| Password guessing | 14 characters minimum, lockout for 15 minutes after 5 failures |
| One password shared by new accounts | Random password for each user, changed at first sign-in |
| Too many rights | Users → role groups → resource groups; the helpdesk can only reset passwords of project users |
| Stolen password hashes on the network | LLMNR off, NTLMv2 only, SMB signing required |
| Old or unneeded services | SMBv1 and print spooler off |
| Unknown computers in the domain | Ordinary users cannot join computers |
| Deleted accounts | Active Directory recycle bin, protected organizational units |
| Actions nobody can trace | Audit of sign-ins, accounts, groups and processes; PowerShell logging |

### Send the events to the SOC
```powershell
.\scripts\Export-SecurityEvents.ps1 -Hours 24
```
In [SOC](https://github.com/Yassinewex/SOC), open **Journaux → Importer**, choose **Windows Security**, and select `windows_security.json`.

---

## 🧩 With my other projects

<img src="docs/images/chain.svg" alt="A phishing email gives a list of sites to Cloud-SOC and rules to Detection-Lab. Cloud-SOC reads the logs of Azure and of the Windows servers. Every project sends its alerts to the SOC" width="900">

| Project | Its part |
|---|---|
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | Reads a suspicious email, says why it is phishing, and writes the rules to find who clicked |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | Runs these rules, and its own, on Windows events, and proves that attacks are detected |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | Watches Azure and Microsoft 365 with Microsoft Sentinel, together with the servers of the office |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | Receives the alerts, for triage and investigation |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | Attacks this lab step by step and measures what the detection rules catch |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | Scans a cloud for misconfigurations and fixes them before an attack (CSPM) |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | Blocks vulnerable code before it ships: SAST, deps, containers (DevSecOps) |
| 🏢 **Active Directory lab** | The Windows network to protect |

---

## ✅ Tests

Each change is tested on GitHub's Windows Server machines:

| Part | How it is tested |
|---|---|
| File share, intranet, server security, event export | **Run for real** on Windows Server 2022 and 2025, twice in a row, then tried as a member, a manager and a stranger |
| Users, groups, GPO, password policy | Unit tests with the real Active Directory modules and simulated answers |
| Domain creation (script 01) | Syntax and script analysis only: it needs restarts, which these machines do not allow |

In the real run, local groups stand in for the domain groups. The complete chain, from an empty server to the finished domain, has not been run automatically.

---

## 🗂️ Files

```
config/    lab.psd1 (all settings), users.csv
scripts/   01 to 05: build the lab · Test-Lab: check it · Export-SecurityEvents: feed the SOC
web/       intranet site
tests/     unit tests and real run
docs/      the original lab, step by step
```

## 🎓 Skills shown
Windows Server administration · Active Directory design · Group Policy · NTFS and SMB permissions · IIS and HTTPS · PowerShell automation · Windows hardening and audit · Automated testing
