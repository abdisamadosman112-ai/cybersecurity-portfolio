# Case report: SSH brute-force attempt against a lab host

**Analyst:** Abdisamad · **Date:** 2026-12-13 · **Environment:** home lab (Kali
VM on Apple Silicon, isolated) · **Tooling:** `scripts/ssh_log_investigator.py`,
`hydra`, `/var/log/auth.log`

> This is a learning exercise carried out entirely against my own lab VM,
> offline. No third-party or production system was involved.

## 1. Summary
A password-guessing attack was run against the lab host's SSH service to
generate evidence, then investigated from the authentication log. The log
showed a single source address making repeated failed logins for the `root` and
`labtarget` accounts within a few seconds, followed by one successful login once
a weak password was guessed. The pattern — a burst of failures from one IP
ending in a success — is the classic signature of a successful brute force.

## 2. Background
I wanted to understand what a brute-force attack actually *looks like* in the
logs a defender reads, rather than just know the term. So I set up a throwaway
account with a deliberately weak password, attacked it from the same VM, and
then put my analyst hat on and worked only from the log.

## 3. Method (how the evidence was created)
1. Started the SSH service on the Kali VM.
2. Created a disposable user `labtarget` with the password `password123`.
3. Ran `hydra` against `127.0.0.1` with a four-word password list.
4. Analysed `/var/log/auth.log` with my own Python tool.

Full commands are in [`../scripts/README.md`](../scripts/README.md).

## 4. Findings
Running the investigator produced:

```
Total failed login attempts seen: 6
Distinct source IPs with failures: 1

127.0.0.1          6 failed attempts  <-- possible brute force
                   when: Dec 13 14:02:10 -> Dec 13 14:02:16 (over 6s)
                   usernames tried: labtarget (4), root (2)

WARNING: successful login(s) from an IP with many failures.
  Dec 13 14:02:17  user 'labtarget' logged in from 127.0.0.1 (6 earlier failures)
```

Key observations:
- **Speed.** Six attempts in six seconds is not a human typing a password. That
  rate alone marks it as automated.
- **Username spraying.** The source tried more than one account name, another
  sign of a tool working through a list rather than one person signing in.
- **Success after failures.** The same IP that failed repeatedly then logged in.
  The weak password was guessed. In a real incident this is the moment the
  attacker got in, and the first thing I'd want to establish on a timeline.

## 5. Impact (if this were real)
An attacker with a valid SSH login has a foothold: they can read files, install
tools, pivot to other hosts, and persist. Because the account here had a weak,
common password and the service accepted password logins, nothing stood between
a scripted guess and access.

## 6. How a blue team stops this
| Control | What it does | How |
|---------|--------------|-----|
| Disable password auth | Removes the thing being guessed | `PasswordAuthentication no` in `sshd_config`, use SSH keys |
| fail2ban | Bans an IP after N failures | Reads the same auth log and adds a firewall rule automatically |
| Rate-limit SSH | Slows bursts | firewall rule, e.g. `iptables` recent module or nftables |
| Don't expose SSH | Removes the attack surface | Put SSH behind a VPN or bastion; never open it to the whole internet |
| Monitor the log | Catches it early | A tool like the one in this repo, run on a schedule or by fail2ban |

## 7. What I learned
- A brute force is obvious in the logs *if someone is looking* — the value is in
  reading the record, not in any one clever trick. That's the same instinct I
  use in compliance investigations: let the data show the pattern.
- The single most effective fix costs nothing: turn off password authentication
  and use keys. Most of the other controls are there for when you can't.
- Writing the detection myself made the log format real to me in a way that just
  installing fail2ban never would have.

## 8. Next steps for the lab
- Add fail2ban to the Kali VM and re-run the attack to watch the IP get banned.
- Extend the tool to read rotated/compressed logs (`auth.log.1`, `.gz`).
- Try the same investigation against `journalctl -u ssh` output on a systemd box.
