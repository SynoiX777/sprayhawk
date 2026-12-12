# Example wordlists

Small sample wordlists so you can try SprayHawk against **your own lab**
(e.g. an HTB / local Active Directory VM). They are intentionally tiny and
generic — not real credentials.

> They use `.example.txt` names on purpose: the repo's `.gitignore` blocks
> `users.txt` / `passwords.txt` so your real engagement wordlists never get
> committed by accident.

```bash
# Password spray (lockout-safe) over SMB against a lab DC
sprayhawk --ps -d LAB.LOCAL --dc 10.10.10.10 \
    -U examples/users.example.txt -P examples/passwords.example.txt --smb --delay 2
```

> Use only against systems you own or are explicitly authorized to test.
