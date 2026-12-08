# 1. Initial Access

## Starting point

Given credential: `e.hills` / `Il0vemyj0b2025!` against `10.1.100.241` (WELCOME.local, DC01).

_Credential confirmed over SMB._

```bash
nxc smb 10.1.100.241 -u e.hills -p 'Il0vemyj0b2025!'

# Result:
SMB         10.1.100.241    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:WELCOME.local) (signing:True) (SMBv1:False) (Null Auth:True) (DC:True)
SMB         10.1.100.241    445    DC01             [+] WELCOME.local\e.hills:Il0vemyj0b2025!

```

_For WinRM failed_

```bash
nxc smb 10.1.100.241 -u e.hills -p 'Il0vemyj0b2025!'

# Result
WINRM       10.1.100.241    5985   DC01             [*] Windows Server 2022 Build 20348 (name:DC01) (domain:WELCOME.local)
WINRM       10.1.100.241    5985   DC01             [-] WELCOME.local\e.hills:Il0vemyj0b2025!


```

since `e.hills` is
not in `Remote Management Users` on DC01. That's a normal "no access" result, not a tooling error.

Bloodhound _Collect data_

```bash
bloodhound-ce-python -u e.hills -p 'Il0vemyj0b2025!' -d WELCOME.local -ns 10.1.100.241 -c all

# Result

INFO: BloodHound.py for BloodHound Community Edition
INFO: Found AD domain: welcome.local
INFO: Getting TGT for user
WARNING: Failed to get Kerberos TGT. Falling back to NTLM authentication. Error: [Errno Connection error (dc01.welcome.local:88)] [Errno -3] Temporary failure in name resolution
INFO: Connecting to LDAP server: dc01.welcome.local
INFO: Found 1 domains
INFO: Found 1 domains in the forest
INFO: Found 1 computers
INFO: Connecting to LDAP server: dc01.welcome.local
INFO: Found 12 users
INFO: Found 55 groups
INFO: Found 2 gpos
INFO: Found 3 ous
INFO: Found 19 containers
INFO: Found 0 trusts
INFO: Starting computer enumeration with 10 workers
INFO: Querying computer: DC01.WELCOME.local
INFO: Done in 00M 57S

```

This connected, authenticated (with a Kerberos -> NTLM fallback warning the first run,
due to `dc01.welcome.local` not resolving locally), and collected:
1 computer, 12 users, 55 groups, 2 GPOs, 3 OUs, 19 containers.

**Follow-up fix — Kerberos resolution:**

```bash
echo "10.1.100.241 dc01.welcome.local WELCOME.local" | sudo tee -a /etc/hosts
```

Re-running collection after this produced a clean run with no Kerberos fallback

```bash
bloodhound-ce-python -u e.hills -p 'Il0vemyj0b2025!' -d WELCOME.local -ns 10.1.100.241 -c all

# Result
INFO: BloodHound.py for BloodHound Community Edition
INFO: Found AD domain: welcome.local
INFO: Getting TGT for user
INFO: Connecting to LDAP server: dc01.welcome.local
INFO: Found 1 domains
INFO: Found 1 domains in the forest
INFO: Found 1 computers
INFO: Connecting to LDAP server: dc01.welcome.local
INFO: Found 12 users
INFO: Found 55 groups
INFO: Found 2 gpos
INFO: Found 3 ous
INFO: Found 19 containers
INFO: Found 0 trusts
INFO: Starting computer enumeration with 10 workers
INFO: Querying computer: DC01.WELCOME.local
INFO: Done in 00M 55S

```

## Lesson

Flag names in offensive tools often _look_ interchangeable (hostname vs. domain,
combined vs. split credentials) but aren't —> verify against the tool's actual
expected input rather than assuming based on a similar flag in a different tool.

---

[Next: Enumeration →](02-enumeration.md)
