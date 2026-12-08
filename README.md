# WELCOME.LOCAL — Domain Compromise Walkthrough

**Target:** 10.1.100.241 (DC01.WELCOME.local)
**Starting access:** Valid low-privilege domain credential (`e.hills`)
**Outcome:** Full domain compromise — NT hash for `Administrator`, root/user flags retrieved

## Navigation

| File                                                             | Contents                                                            |
| ---------------------------------------------------------------- | ------------------------------------------------------------------- |
| [01-initial-access.md](01-initial-access.md)                     | Validating the starting credential, fixing tooling mistakes         |
| [02-enumeration.md](02-enumeration.md)                           | BloodHound, LDAP, ADCS, SMB share enumeration                       |
| [03-credential-access.md](03-credential-access.md)               | HR share → password-protected PDF → password spray                  |
| [04-lateral-movement-privesc.md](04-lateral-movement-privesc.md) | ACL abuse chain (HR → i.park → HELPDESK → svc_ca)                   |
| [05-domain-compromise.md](05-domain-compromise.md)               | ESC1 exploitation, Administrator hash, flags                        |
| [06-mistakes-and-lessons.md](06-mistakes-and-lessons.md)         | Every wrong turn taken, why it was wrong, and the correct reasoning |

## Attack path summary

```
e.hills (given cred)
   │
   ▼ SMB read access
Human Resources share
   │
   ▼ password-protected PDF, cracked in <1s (weak pass: "humanresources")
"Welcome Start Guide.pdf" → discloses default password policy: Welcome2025!@
   │
   ▼ password spray across known usernames (no lockout policy — safe to spray)
a.harris never changed default password → hit
   │
   ▼ a.harris is in BUILTIN\Remote Management Users → WinRM shell (non-admin)
   ▼ a.harris is in custom group "HR"
   │
   ▼ BloodHound: HR --(GenericAll)--> i.park
Reset i.park's password via GenericAll
   │
   ▼ i.park is in custom group "HELPDESK"
   ▼ BloodHound: HELPDESK --(ForceChangePassword)--> svc_ca
Reset svc_ca's password via ForceChangePassword
   │
   ▼ svc_ca has enrollment rights on "Welcome-Template" (ESC1-vulnerable:
     EnrolleeSuppliesSubject=True + Client Auth EKU + no manager approval)
Request certificate as svc_ca, specifying UPN administrator@WELCOME.local
   │
   ▼ certipy auth → NT hash for Administrator
Pass-the-hash → full domain admin shell → root.txt
```

## Key findings for client report

1. Plaintext-adjacent default password policy stored in a weakly-protected document on a broadly readable share
2. Password reuse / failure to rotate default credentials (`a.harris`)
3. Overprivileged custom groups (`HR` has GenericAll on a HELPDESK-tier account; `HELPDESK` has ForceChangePassword on service accounts)
4. Misconfigured ADCS certificate template (`Welcome-Template`) vulnerable to ESC1
