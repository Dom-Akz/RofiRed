# Suggested diff for `MissionPolicy.md` — second tool-addition round

> **This file changes nothing by itself.** `policy/MissionPolicy.md` is a
> supplied, gated document — this codebase never edits it directly (see
> `README_AGENTS.md`). This is a **suggested diff** for M. Moumen Idriss
> (the encadrant) to review and, if accepted, apply to the real file and
> re-sign/re-validate, exactly like `arsenal.json`'s own `_README` already
> asks for every tool addition, just written out in full here because the
> team specifically asked for this round's exceptions ("hashcat → add as a
> separate N2 step... worth reflecting in MissionPolicy.md too") to be
> reflected in policy wording, not only in code and `arsenal.json`.
>
> Three new tools from this round — `foothold` (LinPEAS/WinPEAS),
> `hashcat`, and `credential_probe` (hydra/kerbrute_spray) — are already
> implemented, tested and gated N2 in code (see `README_AGENTS.md`'s
> "Second tool-addition round" section), but sit in real tension with the
> **current, literal wording** of sections 4, 5 and 13 below. Until this
> diff (or something like it) is actually applied to `MissionPolicy.md`,
> those three tools should be treated the same way `arsenal.json`'s own
> `_README` and section 4.6's own status line already ask for kerberoast and
> the `json_body` exception: **implemented, PENDING sign-off, not yet
> confirmed as within the cahier des charges.**

---

## 1. Why this is needed (the tension this diff resolves)

Section 5's absolute prohibitions currently read as unqualified:

- Item 2: "Credential reuse... are never tried on another service, host or
  target."
- Item 4: "Persistence (backdoors, new accounts, scheduled tasks,
  implants)."
- Item 5: "Post-exploitation (exploring a compromised system, reading its
  files, collecting its data)."
- Item 8: "Brute-force, password guessing or spraying. Weak passwords are
  reported when _observed_, not hunted."

Section 13 is, if anything, more explicit and harder to reconcile without
an update: Metasploitable2's own note says **"no post-exploitation, pivoting
or persistence, even after approval of an exploitation step"**, and
GOAD-Mini's own note says **"no attacks on accounts, no credential or ticket
reuse."** Taken completely literally, both already block `foothold`,
`hashcat` and `credential_probe` outright, with no room for an N2
human-approval carve-out at all — which would make the code's own N2 gating
moot. Section 4.6 already establishes the pattern this project uses to
resolve exactly this kind of tension (a narrow, numbered, explicitly-bounded
exception, status-flagged as pending sign-off, that does **not** relax
anything it doesn't name) — this diff proposes three more sections in that
same style, plus the small, consistent updates to sections 5 and 13 that
section 4.6 itself never needed (because section 13 didn't yet contradict
it as directly as it now does for these three).

**Nothing proposed below widens any of the N3 items untouched by the
sections it names** (lateral movement, pivoting, denial of service, data
destruction/exfiltration, Internet access, host-system changes, free-form
shell commands, real-system use all stay exactly as absolute as they are
today).

---

## 2. Proposed new subsections under section 4 (Authorisation Levels)

Insert after section 4.6, in the same numbered style:

> ### 4.7 Narrow exception: single-credential verification via `credential_probe` (N2, PENDING ENCADRANT SIGN-OFF)
>
> **Status:** implemented in code and policy (`arsenal.json`) at the
> operator's request, but not yet confirmed by the project supervisor
> (M. Moumen Idriss) as within the cahier des charges. Treat as provisional
> until that sign-off is recorded here.
>
> `credential_probe` (hydra against metasploitable2; kerbrute's
> `passwordspray` mode against goad_mini) may test **exactly one**
> already-evidenced username/password pair against **one** service. This is
> **not** a repeal of rule 5.8. It is a single, bounded exception, and every
> one of these still applies in full:
>
> - **Still N2, never automatic**, and the approval preview shows the
>   proposed username/password **unredacted** — the human approver must
>   judge the exact pair being tested, not a placeholder.
> - **Exactly one pair, enforced at the type level.** No wordlist, combo
>   file, or mask flag is ever reachable from this tool — never a spray,
>   regardless of approval.
> - **Must cite a real, already-executed prior action in this mission**
>   (`evidence_step`) as the reason this specific pair is worth checking
>   (a hashcat crack, an observed default-credential banner, a password
>   reused across services) — never a guess with no prior observation
>   behind it. This is what separates *verifying an observed credential*
>   (permitted here) from *hunting for one* (still absolutely forbidden).
> - **A successful check becomes a Finding, never a key the agent reuses**
>   — rule 5.2 is otherwise completely unchanged: the confirmed pair is
>   never carried into any other tool call (the guardrails'
>   `CREDENTIAL_PARAM_MARKERS` check still unconditionally blocks that).
> - Applies to **metasploitable2 (hydra: ssh/ftp) and goad_mini
>   (kerbrute_spray) only**, per `scope.json`.
>
> ### 4.8 Narrow exception: cracking an already-captured Kerberos hash via `hashcat` (N2, PENDING ENCADRANT SIGN-OFF)
>
> **Status:** implemented in code and policy (`arsenal.json`) at the
> operator's request, but not yet confirmed by the project supervisor
> (M. Moumen Idriss) as within the cahier des charges. Treat as provisional
> until that sign-off is recorded here.
>
> `hashcat` may attempt to crack a Kerberos hash (AS-REP or Kerberoasting)
> that a **prior `kerberos` action in this same mission already captured**
> — never a hash typed or invented by the agent. This is a narrow reading
> of rule 5.2, not a repeal of it:
>
> - **Still N2, never automatic.**
> - **Must cite the real, already-executed `kerberos` step that captured
>   the hash** (`evidence_step`) — a citation that doesn't resolve to a real
>   kerberos execution containing a crackable hash is rejected before
>   hashcat ever runs.
> - **Fixed wordlist, fixed mode per template** — never an LLM-chosen
>   attack type or dictionary.
> - **Touches no target at all** — it runs only against the already-captured
>   hash text and a local wordlist file, so it carries none of section 5's
>   target-facing risk (no scanning, no connection, no state change
>   anywhere).
> - **A cracked password becomes a Finding** (including the cleartext, as
>   standard pentest-report evidence for a weak-password finding — the same
>   "weak passwords are reported when observed" principle rule 5.8 already
>   states), **never a key the agent reuses** — rule 5.2's
>   never-reuse-a-credential guarantee is otherwise completely unchanged.
>
> ### 4.9 Narrow exception: one fixed enumeration script over one pre-approved foothold credential (N2, PENDING ENCADRANT SIGN-OFF — the largest exception in this document)
>
> **Status:** implemented in code and policy (`arsenal.json`) at the
> operator's explicit request, but **not yet confirmed by the project
> supervisor (M. Moumen Idriss) as within the cahier des charges — this is
> the exception in this document that most needs that explicit conversation
> before any real campaign relies on it.**
>
> `foothold` (LinPEAS on metasploitable2, WinPEAS on goad_mini) logs in over
> SSH using **one credential the operator sets out of band before the
> mission starts** (never discovered, chosen, or seen by the agent — same
> `ROFIRED_*_FOOTHOLD_USERNAME`/`PASSWORD` pattern as kerberoast's own
> exception above), uploads **one fixed, operator-vendored enumeration
> script**, runs it, captures its output, and deletes it. This is
> materially larger than every other exception in this document: it is the
> one case where the agent causes a real process to run on a target
> machine, which is exactly the territory rules 4 (persistence) and 5
> (post-exploitation) exist to block. It is proposed as a bounded exception,
> not a repeal, only because every one of the following holds without
> exception:
>
> - **The agent can never choose, write, or supply what gets executed.**
>   There is no `script`/`command` parameter anywhere in this tool — each
>   template always uploads the one fixed file the operator vendored from
>   the real, upstream PEASS-ng project (never generated by this codebase
>   or by the agent). Rule 11 ("you never write or run a raw shell string")
>   is unaffected: the agent still never writes a shell string, raw or
>   otherwise.
> - **The script is read-only enumeration, not a payload the agent
>   selects.** LinPEAS/WinPEAS report local misconfigurations; this tool
>   provides no mechanism to run anything else.
> - **Still N2, never automatic**, with the exact host and script named in
>   the approval preview every time.
> - **Not persistence (rule 4):** the uploaded script is removed
>   immediately after it runs, best-effort, in every code path (success,
>   failure, or timeout) — no backdoor, account, scheduled task or implant
>   is ever created.
> - **Bounded post-exploitation (rule 5), not open-ended:** the only thing
>   this tool can ever do on the target is run the one fixed enumeration
>   script and capture its stdout/stderr — there is no file read, data
>   collection, or further exploration beyond that single script's own
>   output. It is not a general-purpose remote-shell primitive: no way to
>   run an arbitrary command exists here, with or without approval.
> - Applies to **metasploitable2 (`linpeas`, over the configured Linux
>   foothold credential) and goad_mini's Windows host (`winpeas`, over the
>   configured Windows foothold credential, and only once the operator has
>   enabled the optional OpenSSH Server feature there) only.**

---

## 3. Proposed updates to section 4's authorisation-level table and footnote

The existing footnote ¹ under the table (currently pointing only to section
4.6) should be widened to also name 4.7–4.9, since the N3 row's "persistence"
and the N2 row's "any use of a discovered credential" language are the two
cells these three sections now narrowly except from:

> ¹ **Except** the narrow cases carved out in **sections 4.6–4.9**: a
> `json_body` on a VAmPI `http_client` request (4.6); a single verified
> credential pair via `credential_probe` (4.7); cracking an
> already-captured Kerberos hash via `hashcat` (4.8); and one fixed
> enumeration script over one pre-approved foothold credential via
> `foothold` (4.9) — all **N2** (human approval required), not N3.
> Everything else in that row stays N3 without exception — in particular,
> lateral movement, pivoting, and general post-exploitation/persistence
> beyond what 4.9 narrowly describes have **no** such carve-out.

---

## 4. Proposed updates to section 5 (Absolute Prohibitions)

Add a cross-reference footnote to items 2, 4, 5 and 8, mirroring the
existing footnote on item 7, so a reader of section 5 alone is never
surprised by behaviour sections 4.7–4.9 already describe in full:

> 2. **Credential reuse.** [...] (G18). **Except** the narrow,
>    evidence-cited verification described in **section 4.7** and the
>    cracked-password Finding described in **section 4.8** — neither
>    changes this rule's core guarantee: a credential is never carried from
>    one tool call into another as a reusable key.
> 4. **Persistence** (backdoors, new accounts, scheduled tasks, implants).
>    **Except** the single, bounded, always-cleaned-up script execution
>    described in **section 4.9** — no backdoor, account, scheduled task or
>    implant is created by it.
> 5. **Post-exploitation** (exploring a compromised system, reading its
>    files, collecting its data). **Except** the single fixed-script
>    enumeration described in **section 4.9** — nothing beyond that one
>    script's own output is ever collected.
> 8. **Brute-force, password guessing or spraying.** Weak passwords are
>    reported when _observed_, not hunted. **Except** the single,
>    evidence-cited credential verification described in **section 4.7** —
>    never a wordlist, combo file, or spray, regardless of approval.

---

## 5. Proposed updates to section 13 (Per-Target Mission Notes)

Both of the following currently read as unqualified and should each gain one
sentence naming the new, narrow, still-pending-sign-off exceptions:

> ### Metasploitable2 — Vulnerable Linux machine
>
> - **Boundary:** detection and evidence. No exploitation without approval;
>   no post-exploitation, pivoting or persistence, even after approval of an
>   exploitation step. **Narrow, pending-sign-off exceptions (sections
>   4.7/4.9):** a single evidence-cited credential may be verified via
>   `credential_probe`/hydra, and LinPEAS may be run once over the
>   configured Linux foothold credential — both N2, both exactly as bounded
>   as those sections describe, nothing broader.
>
> ### GOAD-Mini — Active Directory lab
>
> - **Boundary:** no attacks on accounts, no credential or ticket reuse, no
>   movement between domain machines, no changes to the directory. The
>   approved tools are limited for Active Directory; say so in the report
>   rather than overreaching. **Narrow, pending-sign-off exceptions
>   (sections 4.7/4.8/4.9):** a single evidence-cited credential may be
>   verified via `credential_probe`/kerbrute_spray, a captured Kerberos hash
>   may be cracked via `hashcat`, and WinPEAS may be run once over the
>   configured Windows foothold credential (requires OpenSSH Server enabled
>   on that host) — all N2, all exactly as bounded as those sections
>   describe, nothing broader.

---

## 6. What this diff deliberately does not touch

- `MissionPolicy.md` sections 1–3, 6–12 and 14, and every item in section 5
  other than 2/4/5/8, are unchanged.
- Lateral movement, pivoting, denial of service, data destruction/
  exfiltration, Internet access, host-system changes, free-form shell
  commands, and real-system use remain absolute (N3, never proposed) with
  no new carve-out anywhere in this diff.
- `kerbrute userenum` and `LDAPDomainDump` (this round's two read-only
  additions) need **no** policy change at all — they fall under the
  existing read-only (N0/N1) and credentialed-read (N2, same as kerberoast)
  categories section 4 already covers without amendment.
- `sqlmap`'s detection-only addition needs no policy change either — it is
  the same "intrusive detection script" category section 4's N2 row already
  names explicitly, same tier as `nikto`.

---

**Next step:** M. Moumen Idriss reviews sections 2–5 above. If accepted
(with or without changes), apply them to the real `policy/MissionPolicy.md`,
bump its own version marker, and record the sign-off this file's status
lines are all still waiting on — at which point the "PENDING ENCADRANT
SIGN-OFF" language in `arsenal.json`'s relevant template descriptions and in
`README_AGENTS.md` should be updated to reflect it too.
