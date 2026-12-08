# 6. Mistakes Made & Corrected Reasoning

This section exists specifically to capture every point where an assumption or
tool-output reading was wrong, and _why_ — this is usually the most useful part of a
writeup for actually learning from an engagement, more than the clean happy-path
narrative.

## 1. Credential syntax: combining user:pass into `-p`

```
-p 'e.hills:Il0vemyj0b2025!'
```

Wrong because `-u`/`-p` are separate raw fields, not a combined `user:pass` string.
This pattern likely came from habitually copying creds out of a dump file formatted
as `user:pass`, without adjusting for the target tool's actual flag semantics.

## 2. `-d` taking a hostname instead of a domain name

```
-d DC01   (wrong — hostname)
-d WELCOME.local   (correct — domain name)
```

Caused a DNS SRV lookup to fail silently with a generic timeout rather than an
obviously-wrong-input error, which made the root cause less visually obvious than
the first mistake.

## 3. Conflating "outbound object control" with AS-REP roasting

Stated reasoning at the time: _"e.hills has no outbound object control so we won't
be able to AS-REP roast."_

**Why this was wrong:** these are two unrelated attack primitives.

- **Outbound object control** = ACL edges _from_ a principal onto other objects
  (GenericAll, WriteDACL, ForceChangePassword, etc.) — governs what that principal
  can _do to_ other accounts.
- **AS-REP roasting** = targeting _any_ account in the domain with
  `UF_DONT_REQUIRE_PREAUTH` set on its own account — has nothing to do with what
  `e.hills` controls. You don't need control over anything to AS-REP roast; you need
  to find an account, anywhere in the domain, with that flag set.

Having zero outbound ACL edges says nothing about AS-REP roastability. The two were
checked independently and correctly turned out to both be dead ends, but for entirely
different reasons — worth not short-circuiting one check based on the other's result
in future engagements.

## 4. Reading a flat BloodHound node CSV as if it contained path data

A CSV listing computers/users/groups/OUs/GPOs with properties (including an
`isTierZero` boolean) was initially treated as a candidate source for "shortest path
to Domain Admins." It isn't — it contains **no edges/relationships**, only node
properties. Path data only exists in BloodHound's graph (GUI, Cypher queries, or the
edge-containing parts of the ingested data), never in a flat node export. Caught
before a wrong conclusion was drawn, but worth noting because it's an easy trap:
`isTierZero: true` on `Domain Admins`/`Enterprise Admins`/the DC is expected default
labeling, not a finding, and a node list alone cannot show how to reach them.

## 5. Trusting certipy's `-vulnerable` filtered output on a bad run

The first `certipy find -vulnerable` run reported finding 34/12 templates but then
output `Certificate Templates: [!] Could not find any certificate templates` —
alongside two unrelated timeouts (remote registry, web enrollment check over HTTP/
HTTPS, which were disabled anyway and _expected_ to time out). The inconsistency was
correctly treated as a connectivity/timing artifact rather than a clean "nothing
vulnerable" result, and a clean re-run without the `-vulnerable` filter produced
the real, usable template data — including the ESC1-vulnerable `Welcome-Template`
that the first run had effectively hidden.

## 6. Misreading nxc's `(Pwn3d!)` marker as admin-equivalent access

When `a.harris` returned `(Pwn3d!)` over WinRM, this was initially described as
likely admin-equivalent, with the reasoning "local admin on a DC = domain admin."

**Why this was wrong:** `(Pwn3d!)` only means nxc successfully executed a command —
for WinRM, that requires membership in `BUILTIN\Remote Management Users`, **not**
local admin or any elevated group. `a.harris`'s own `whoami /all` showed only
`Remote Management Users` and a custom `HR` group — confirmed non-admin by
`net localgroup Administrators` (only `Administrator`, `Domain Admins`,
`Enterprise Admins` listed) and by the DCSync attempt against this account correctly
failing with an access-denied error. The correction was made before any further
wrong action was taken, but it's a reminder not to read a success marker as implying
more privilege than the marker actually certifies.

## 7. Running `net rpc group members "Domain Admins"` and misreading its output

```bash
net rpc group members "Domain Admins" -U WELCOME.local/a.harris%'Welcome2025!@' -S 10.1.100.241
```

This lists the **members of the Domain Admins group** — the `-U` flag only supplies
credentials to run the query, it does not filter results by that user. The output
(`WELCOME\Administrator`) was momentarily treated as if it answered "is a.harris a
Domain Admin?" It does not answer that question at all; it was the wrong query for
that purpose. The right check was `whoami /all` from an authenticated shell, or a
BloodHound lookup of the user's own group memberships.

## 8. Submitting the Administrator NT hash as the "root flag"

```
aad3b435b51404eeaad3b435b51404ee:0cf1b799460a39c852068b7c0574677a
```

This is a **credential artifact** (used for pass-the-hash authentication), not a
flag. It was submitted as if it were the answer to "what is the root flag," and was
incorrect. The actual flag is a text file (`root.txt`) that must be read _after_
using the hash to authenticate — the hash gets you access; it is not itself the
proof-of-access token the lab is asking for. Same category of confusion as asking
"what was the password for i.park/svc*ca" — those were values \_set* during the
engagement (via password reset abusing GenericAll/ForceChangePassword), not values
_discovered_, and conflating "a credential I generated" with "an answer I'm looking
for" caused friction at two separate points.

## General takeaway

Several of these mistakes share a pattern: treating a tool's _output_ or a
successful _action_ as automatically answering a _broader_ question it wasn't
actually designed to answer (a success marker ≠ privilege level, a group-membership
listing ≠ a specific user's membership, a derived hash ≠ a flag, a node export ≠ a
path graph). The fix in each case was the same: go check the more specific,
authoritative source directly (`whoami /all`, the BloodHound graph, the actual flag
file) rather than inferring from an adjacent piece of output.

---
