# SSH Log Investigator

A small Python tool that reads a Linux SSH authentication log and reports who
has been trying (and failing) to log in: which source IPs, how many attempts,
which usernames they guessed, and over what time window. It also flags any IP
that failed many times and *then* succeeded, which can mean a brute-force
attack found a weak password.

This is a **blue-team / defensive** tool. It only reads a log file. It makes no
network connections and changes nothing on your machine.

## Why I built it
I spent two years on security operations at a large venue and I now do
investigative work at HMRC, so "read the record, find the pattern, write it
up" is familiar ground. This project does the same thing for an SSH log.

## Running it

```bash
# Read the live log on a Debian/Ubuntu/Kali box (needs sudo to read it)
sudo python3 ssh_log_investigator.py /var/log/auth.log

# Or analyse a saved copy, no sudo needed
python3 ssh_log_investigator.py samples/auth.log
```

Options:

| Flag | Meaning | Default |
|------|---------|---------|
| `--top N` | Show the N busiest source IPs | 10 |
| `--brute-threshold N` | Failures from one IP to flag as a possible brute force | 5 |

A ready-made `samples/auth.log` is included so you can see the output without
touching a real system.

## How it works (plain English)
1. It reads the log one line at a time.
2. A regular expression picks out the lines sshd writes for a **failed
   password**, pulling the timestamp, the username, and the source IP.
3. It counts failures per IP, remembers which usernames each IP tried, and
   notes the first and last attempt.
4. It also spots **successful** logins. If a success comes from an IP that
   already failed a lot, that gets a loud warning.
5. It prints a report sorted by the noisiest IPs.

---

## Generating your own evidence (safe lab only)

To see the tool light up with real brute-force data, you can make your Kali VM
attack **itself**. The point is to produce log entries to investigate, on a
machine you own, fully offline.

> **Rules — read these first**
> - Do this **only** against your own Kali VM in your own home lab.
> - Point the attack at `127.0.0.1` (the VM talking to itself) or at a second
>   VM you own. Never at another computer, a cloud host, a router, or anything
>   on a network you don't own. Running a password-guessing tool against a
>   machine you don't have written permission to test is illegal in the UK
>   under the Computer Misuse Act 1990, and similar laws elsewhere.
> - Keep the VM's network set to a host-only / internal mode if you can, so
>   nothing leaves your Mac.

### Step 1 — turn SSH on inside Kali
```bash
sudo systemctl start ssh
sudo systemctl status ssh      # should say "active (running)"
```

### Step 2 — make a throwaway target account with a weak password
This is the account the attack will try to guess. Delete it when you're done.
```bash
sudo useradd -m labtarget
echo 'labtarget:password123' | sudo chpasswd
```

### Step 3 — run the password-guessing tool against localhost
`hydra` ships with Kali. Here it tries a short list of common passwords for the
`labtarget` user, against the VM itself:
```bash
# a tiny wordlist for the demo
printf 'letmein\nadmin\n123456\npassword123\n' > ~/lab-passwords.txt

hydra -l labtarget -P ~/lab-passwords.txt ssh://127.0.0.1
```
It will report when it finds `password123`. That's expected — the account was
built to be guessable.

### Step 4 — investigate the log you just created
```bash
sudo python3 ssh_log_investigator.py /var/log/auth.log
```
You should see `127.0.0.1` at the top with several failures and a
"possible brute force" flag, followed by a successful login warning.

### Step 5 — clean up
```bash
sudo userdel -r labtarget       # remove the throwaway account
rm ~/lab-passwords.txt
sudo systemctl stop ssh         # turn SSH back off if you don't need it
```

See [`../writeups/ssh-bruteforce-investigation.md`](../writeups/ssh-bruteforce-investigation.md)
for the full investigation written up as a case report.
