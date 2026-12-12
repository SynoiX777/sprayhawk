# Example wordlists

Small sample wordlists so you can try SprayHawk against **your own lab**
(e.g. an HTB / local Active Directory VM). They are intentionally tiny and
generic — not real credentials.

```bash
# Password spray (lockout-safe) over SMB against a lab DC
sprayhawk --ps -d LAB.LOCAL --dc 10.10.10.10 \
    -U examples/users.txt -P examples/passwords.txt --smb --delay 2
```

> Use only against systems you own or are explicitly authorized to test.
