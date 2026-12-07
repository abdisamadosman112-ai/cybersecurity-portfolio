# My Home Lab

A safe practice environment on my MacBook Air (Apple Silicon, 8 GB RAM).

## Setup
| Part | What | Why |
|------|------|-----|
| UTM 5.0.9 | Free virtual machine app for Apple Silicon | Runs other operating systems in a window, isolated from my Mac |
| Kali Linux 2026.3 (ARM64) | Security-focused Linux with 600+ tools | The attacker machine I learn with |

The Kali installer was checked against the official SHA-256 checksum from kali.org before use.

## Creating the Kali VM in UTM
1. Open **UTM** and click **+** (Create a New Virtual Machine).
2. Choose **Virtualize**, not Emulate. Virtualize runs at full speed because Kali ARM matches the Mac's chip.
3. Choose **Linux**.
4. Under **Boot ISO Image**, click **Browse** and pick `~/Downloads/Home Lab/kali-linux-2026.3-installer-arm64.iso`.
5. Hardware: **Memory 4096 MB** and **CPU cores 2**. That's half the Mac's memory, so macOS stays smooth.
6. Storage: **40 GB**. The space is only used as files are added.
7. Shared directory: skip it.
8. Name it **Kali**, then click **Save**.
9. Press **Play** (▶) to boot the installer.

## Kali installer choices
| Question | Choose |
|----------|--------|
| Install type | **Graphical install** |
| Language / location / keyboard | English / United Kingdom / British English |
| Hostname | `kali` |
| Domain | leave blank |
| Full name / username | your first name / a lowercase username |
| Password | a strong one you'll remember. Write it down safely. |
| Partition disks | **Guided - use entire disk**, then **All files in one partition** |
| Software selection | keep the defaults (Xfce desktop + top 10 tools) |
| Finish | when it says "Installation complete", **remove the ISO** first (in UTM: CD/DVD icon → Eject), then Continue |

## Lab notes
Each exercise gets its own file in this folder, for example `01-first-commands.md`.
