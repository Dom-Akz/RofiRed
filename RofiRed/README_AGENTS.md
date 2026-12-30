# RofiRed agentic core — what this delivery contains

Built against `ch.pdf`/`ch.md` (cahier des charges), `MissionPolicy.md`, `policy.json`
and `scope.json` as supplied in the PFA project. This note is for the team, not
for the agent (that's `policy/MissionPolicy.md`).

## Layout added/changed

```
policy/
  MissionPolicy.md      copied as-is
  policy.json            copied as-is
  scope.json             FIXED (see "scope.json fix" below)
  arsenal.json            NEW -- did not exist in the shared project (see below)
integrity/
  policy.manifest.json   regenerated with real sha256 hashes, covers all 4 policy files
scripts/
  VerifyPolicy.sh        FIXED (see "VerifyPolicy.sh bug" below)
  generate_manifest.py   NEW -- run after any policy/ edit to refresh the manifest
rofired/
  agents/                NEW -- the whole agentic core (see below)
  db/
    store.py              YOURS -- the real audit-log/memory store, used as-is (see below)
    schema.sql            YOURS -- used as-is
  reporting/
    report_generator.py   NEW -- reads straight from rofired/db/store.py's Store
  server/                 NEW -- dashboard backend (FastAPI), see "Dashboard" below
    app.py                 the HTTP API + serves rofired/dashboard/ as static files
    runner.py               runs missions in background threads, answers N2
                             approvals from the API instead of cli.py's input()
    __main__.py              `python -m rofired.server`
  dashboard/              NEW -- the dashboard frontend: plain HTML/CSS/JS, no
                           build step, no CDN dependency (served by server/app.py)
test/
  test_*.py               80 tests, all passing (pytest -q), including your test_store.py
                           (1 more skips automatically if nmap isn't installed --
                           see test_server.py::test_findings_and_hosts_endpoints...)
requirements.txt          NEW -- pydantic, langgraph, requests, pytest, fastapi,
                           uvicorn, httpx (the last three are the dashboard's)
Dockerfile, docker-compose.yml, docker/entrypoint.sh, .dockerignore
                           NEW -- see "Running it in Docker" below; `entrypoint.sh`
                           runs either the CLI or the dashboard (`... serve`)
```

## `rofired/agents/` module map

- `schemas.py` — the strict `AgentDecision` JSON contract from MissionPolicy.md
  section 11, plus `Finding`/`Evidence`/`Host`/`Service`/`Observation`/`ActionLogEntry`.
  `Finding` *cannot be constructed* without evidence, and a `cve_id` cannot be set
  without `cve_lookup` evidence — section 9.1 is enforced by the type, not just
  by prompt wording. `AgentDecision.level` is restricted to `N0`/`N1`/`N2` at the
  type level: the LLM cannot even express `N3` (forbidden), let alone have it honoured.
- `config.py` — paths and runtime knobs (Ollama host/model, NVD rate limit,
  `STORE_DB_PATH`, etc.), all overridable by environment variable. LLM defaults
  to `qwen3:8b` (`ROFIRED_OLLAMA_MODEL` to override).
- `policy_loader.py` — the only module that parses `scope.json`/`policy.json`/
  `arsenal.json`. Computes each target's *effective* scope as the intersection of
  `target.ips` and `allowed.ip_ranges` (the stricter reading), and surfaces any
  mismatch as a warning rather than silently resolving it either way.
- `guardrails.py` — scope check, whitelist/parameter check, and an **independently
  computed** authorisation level (never trusts `AgentDecision.level` as anything
  more than a floor: `final_level = max(computed_level, declared_level)`). This is
  the safety-critical module; see `test/test_guardrails.py`.
- `prompt_injection.py` — untrusted-data fencing + heuristic injection detection
  for section 7; `graph.py` scans every tool's stdout with it and records a hit
  as an `observations` row of kind `injection_attempt`.
- `tools/` — nmap/whatweb/nikto (subprocess, argv-list only, no shell), the VAmPI
  HTTP client (in-process `requests`), `man_page`, `cve_lookup` (NVD, rate-limited;
  caching now lives in `Store.cache_cve`/`cached_cve`, see below), and
  `kerberos_tool.py` (Impacket AS-REP roasting/Kerberoasting for GOAD-Mini — see
  "Kerberos addition" below; this one is NOT part of the original tool list).
- `analysis.py` — `parse_nmap_xml()` turns nmap's `-oX` output into `Host`/`Service`
  records; `correlate_cve_findings(store, mission_id)` is a **batch pass run once,
  at mission end**, that turns every successful `cve_lookup` execution already in
  the Store into a `Finding` via `Store.add_finding`, matched against recorded
  services by product (+ exact version for `probable` confidence, section 9.2).
  This is what makes "every CVE/CVSS must come from a cve_lookup result in the
  log" (section 9.1) true by construction, and `schema.sql`'s own CHECK
  constraints enforce it a second time at the database level. **Not idempotent**
  — call it once per mission, which `graph.py`'s `wrap_up` node does.
  `record_kerberos_finding()` is the same idea for a recovered Kerberos hash
  (section 5.2: "credentials are findings to report, never keys to use"),
  called right after execution rather than batched (see "Kerberos addition").
- `prioritization.py` — a small, independently unit-tested `prioritize()` over
  Pydantic `Finding` objects (CVSS first, confidence as tiebreaker, section 9.3 /
  BF05). `report_generator.py` re-implements the same ordering directly over
  `Store` dict rows (it never materialises `Finding` objects), so the two aren't
  wired together — kept this way so `prioritization.py`'s logic stays covered by
  its own isolated test even though the report takes the DB-row path. Worth
  collapsing into one implementation later if that duplication starts to drift.
- `llm_client.py` — `OllamaClient`, strict JSON validation (`format: "json"`,
  temperature 0.1), limited retries then stop (section 11 / ch.pdf "Fiabilité").
  Every attempt (success or failure) is logged to `Store.record_llm_call` via an
  `on_attempt` callback, so `report_generator.py`'s reliability section is read
  straight back from the audit log, not from in-memory counters.
- `graph.py` — the LangGraph mission state machine (ch.pdf figure 2):
  `plan → guardrails → (pending_approval → pause for the operator) → execute →
  Store → loop`, or `finish`/`stop → wrap_up (correlate CVEs + report)`. See
  "Store integration" below for what changed here.
- `cli.py` — the operator interface (BF14): `python -m rofired.agents.cli --targets
  vampi metasploitable2 goad_mini`. One `Store` mission per target (matches
  `store.py`'s singular `missions.target_id` column and ch.pdf 5.1's per-target
  protocol — several `--targets` just run one mission after another, not
  concurrently). Approve/refuse/modify N2 actions; blank input is logged as
  Store's `timeout` decision and counted as a refusal (section 8); `stop` or
  Ctrl+C is the emergency stop, handled immediately.
- `rofired/reporting/report_generator.py` — the 8-section Markdown report
  (section 12), reading only from `Store` — including `Store.verify_chain()`,
  whose result is printed at the top of every report ("tampering detected" is a
  real, checked state, not a hopeful header).

## New tool: `record_finding` -- closes the "mission finished, 0 findings" gap (this round's change)

**Symptom**, reported from a real VAmPI mission: the agent ran a full,
productive recon (`ffuf` endpoint discovery, `http_client` inspecting
`/users/v1/_debug`, which returned full user records with no auth header,
a `cve_lookup` that found nothing, a blocked login attempt) and finished
cleanly -- but the Findings tab showed 0 findings, even though VAmPI is
built to demonstrate OWASP API Top 10 issues (broken object-level auth,
excessive data exposure, ...) that are real, reportable vulnerabilities.

**Root cause.** Before this change there were exactly two automatic paths
that create a `findings` row: `analysis.correlate_cve_findings()` (needs an
nmap-discovered service plus a matching `cve_lookup` result) and
`analysis.record_kerberos_finding()` (needs a cracked AS-REP/Kerberoast
hash). Neither can ever fire for a REST-API-shaped mission: VAmPI has no
nmap services to scan and no Kerberos, and its real vulnerabilities are
logic/access-control flaws that are structurally not CVE-matchable. A
mission could do everything right and still structurally be unable to
report anything.

**Fix.** A third `record_finding` tool, added as a "runtime-mediated
meta-tool" exactly like `man_page`/`cve_lookup` (no `policy/arsenal.json`
entry, early-return branch in `GuardrailEngine._evaluate_action()`,
JSON-in-stdout dispatch convention) so it needed zero edits to any of the
four sign-off-gated policy files. It lets the LLM itself propose a finding,
but only as a pointer to evidence that already exists:

- `guardrails.py`'s `_evaluate_record_finding()` blocks any attempt to pass
  a `cve_id`/`cvss_score` (those stay exclusive to the real `cve_lookup`
  correlation path -- MissionPolicy.md 9.1: "every CVE identifier and CVSS
  score... must come from a `cve_lookup` result that appears in the log"),
  blocks credential-like parameters (reusing the same `G18` markers),
  requires a non-empty `title`/`description`, and requires `confidence` to
  be one of the real `ConfidenceLevel` values.
- `guardrail_agent.py`'s `_dispatch_record_finding()` resolves the cited
  `evidence_step` against *this mission's own action log* at execution
  time -- if that step never ran, it fails closed with a `ParameterError`
  (never a crash, never a silently-accepted claim), and otherwise builds
  the finding's `evidence_excerpt` from that step's real `stdout`.
- `analysis.record_llm_finding()` / `analyst_agent.py` write it to the same
  `findings` table the other two paths use, with `cve_id`/`cvss_source`
  left `NULL`/`'none'` -- `Store.mission_stats()`'s existing severity
  bucketing (confidence -> severity when there's no CVSS) already handles
  this correctly with no `Store` changes needed.
- `system_prompt.py` teaches the LLM the tool's shape and the one rule that
  matters: cite a step that actually ran, never invent a CVE here.

This isn't a new design decision overriding the policy -- MissionPolicy.md
9.2's "to verify" confidence level is explicitly defined to cover "no
`cve_lookup` result available", so non-CVE findings were always
anticipated, just never reachable before. Tests: `test_guardrails.py` (8
new cases: accepts a well-formed decision, rejects each missing required
field, rejects an invalid confidence value, rejects a free-text CVE claim,
rejects a credential-like parameter), `test_guardrail_agent.py` (fails
closed when the cited step never ran), `test_analyst_agent.py` (a full
`http_client`-evidence -> `record_finding` -> real `findings`-row
end-to-end case). Existing missions recorded before this change still show
their original 0 findings in the dashboard -- this only takes effect on
missions run after it.

## Dashboard redesign: Graphs, Report & export, and one shared visual system (this round's change)

Three things changed, all in `rofired/dashboard/` (`styles.css`/`app.js`),
none in the Python backend:

- **Design tokens.** `styles.css` now centers on an instrument-panel teal
  "signal" accent (`--signal`) instead of a generic indigo, removes every
  `text-transform: uppercase` label, and -- the one domain-grounded device
  the whole redesign is built around -- gives the N0-N3 authorisation
  level its own first-class color ramp (`--lvl-n0` .. `--lvl-n3`), separate
  from the severity and status ramps it used to borrow (`statusBadge()`
  had no N0-N3 entries at all, so every level used to render as the same
  flat grey chip). A new `levelBadge()` function and a `.lvl` chip class
  carry this everywhere a level is shown (Actions table, approval panel).
  A `.meta` utility (small dot-divider between inline facts) replaces the
  ad hoc `&middot;`-joined strings that were scattered across the mission
  banner, target cards, the Assets host header and the Findings counts
  line, and decorative `&rarr;` suffixes are gone from the "Open" and
  "Decide in chat" buttons.
- **Graphs**, previously five identical flat `<div>` bar-row lists, is
  rebuilt as real charts -- still hand-rolled vanilla JS/inline SVG with
  zero CDN dependency (this dashboard is explicitly built to work
  air-gapped; see the module docstring in `app.js`). Findings-by-severity
  and approvals-by-decision are part-to-whole donuts (`donutChart()`,
  `stroke-dasharray`/`stroke-dashoffset` on SVG circles) with a legend and
  a center total; actions-by-level, actions-by-status and LLM-calls-by-
  validity are horizontal bar charts (`hbarChart()`) with real percentage
  gridlines, every bar colored from the same semantic palette (the level
  chart uses the N0-N3 ramp -- the one most directly tied to this
  project's actual safety model).
- **Report & export** was a single card with three plain buttons and a
  raw Markdown dump; it's rebuilt to the two-column layout requested
  (mission picker / suggested-but-editable title / "data to include" /
  export format on the left, a live document preview on the right). The
  checklist is real, not decorative: it's built from
  `reporting/report_generator.py`'s own section headings (`_REPORT_SECTIONS`
  in `app.js`, matched against the generated Markdown's `## ` lines), shows
  a live snippet of each section's actual content, and drives both the
  preview and the exports. Four export formats: **Data** (`.json`, the
  existing full `export.json` endpoint, unfiltered), **Markdown**
  (`.md`, the exact generator output, unfiltered), **PDF** (the browser's
  own print-to-PDF -- `window.print()` against a `#print-root` container
  and a `@media print` stylesheet, so no PDF library is needed either),
  and **Word** (an HTML document served with a `.doc` filename/MIME, which
  Word opens natively -- explicitly *not* a real OOXML `.docx`, and the
  UI says so in a toast rather than letting the extension imply otherwise).
  The checklist only trims the PDF/Word copy: MissionPolicy.md section 12
  requires all eight sections in the signed mission record, so the Data
  and Markdown exports are always complete regardless of what's unchecked,
  and the page says this outright rather than leaving it to be discovered.
- Verified by hand with a throwaway copy of a real mission's database (so
  the real "0 findings" mission in the screenshots that prompted this work
  could be checked against actual recorded findings, not just an empty
  state) and a full Playwright pass over all eight tabs in both themes;
  no backend code or tests were touched by this round, so the existing
  Python suite is the regression check.

## Bug fix: ffuf `base_path` rejected real VAmPI prefixes like `users/v1` (this round's change)

**Symptom**, reported from a real mission run against VAmPI: the LLM tried to
go one level deeper than an already-confirmed `users` prefix and the action
was blocked with

```
Guardrail blocked this action: parameter rejected: value 'users/v1' is not a
single safe URL path segment (only letters, digits, '_', '-', max 64 chars;
no '.', no '/' -- no path traversal, no extra segments)
```

**Root cause.** `base_path` (ffuf's `subpath_discovery` template — see
"`ffuf` addition" below) is the *only* parameter anywhere in `arsenal.json`
typed `"url_segment"`, and `base.py`'s `_validate_url_segment` enforced
exactly one path segment, no `/` at all. That's too strict for VAmPI's real
surface, which nests a version under each resource (`/users/v1/...`,
`/books/v1/...`) rather than exposing it as a single flat word —
`endpoint_discovery` correctly finds `users`, but fuzzing one level under the
*actual* API means going under `users/v1`, two segments. (It was not
`http_client` being blocked here, despite how the request reads: `http_client`'s
own `path` parameter was already multi-segment-aware — see `guardrails.py`'s
belt-and-braces `build_url()` check from an earlier round, added specifically
so a bad `path` fails closed instead of crashing. The single-segment
restriction lived only in ffuf's `base_path`.)

**Fix — `rofired/agents/tools/base.py` only.** `_validate_url_segment` now
accepts **one or more** `/`-separated segments, each still restricted exactly
the way the single segment always was (letters/digits/`_`/`-` only, 1–64
chars, no `.` at all) — so no segment, and therefore no value as a whole, can
ever be `.` or `..` or contain either. No segment may be empty either, which
blocks a leading `/`, a trailing `/`, and `//` the same way dots are blocked —
so this still can't encode an absolute path, a scheme/host (`http://...`), or
a query string. A new cap of 6 segments keeps a value from building an
arbitrarily long fuzz target. `users/v1`, `books/v1`, and `me` are all now
accepted; `..`, `../../etc`, `/users`, `users/`, `users//v1`, and anything
over 6 segments are all still rejected — see `test_guardrails.py`'s
`test_ffuf_subpath_discovery_accepts_a_safe_multi_segment_base_path` /
`test_ffuf_subpath_discovery_rejects_unsafe_base_path` and
`test_ffuf_tool.py`'s `test_subpath_discovery_appends_a_safe_multi_segment_base_path`.
`ffuf_tool.py`'s module docstring was updated to match (it used to describe
`base_path` as a single segment).

**Deliberately *not* changed, and why:**
- `policy/arsenal.json`'s `"type": "url_segment"` declaration for `base_path`
  is untouched — the type name is just a label; what it actually validates
  lives in `base.py`, so widening it needed no schema change. The template's
  human-readable `"description"` string *is* now slightly stale (it still
  says "a single path segment only ... cannot ... encode a second path"),
  and that string is shown to the LLM verbatim (`system_prompt.py`'s
  `_arsenal_summary()` includes every template's `description`) — but
  `arsenal.json` is one of the four integrity-manifest-tracked policy files
  this project's own rules say needs the supervisor's sign-off before any
  edit, so it was left alone rather than changed unilaterally. Suggested
  one-line fix for whoever signs off on it: replace "'base_path' is a single
  path segment only (letters/digits/_/- , no '.', no '/'): it can never
  contain '..' or encode a second path, so it cannot be used to escape the
  scope-resolved host or traverse outside the fuzzed prefix." with
  "'base_path' is one or more safe '/'-separated segments (letters/digits/_/-
  per segment, no '.', no empty segment): it can never contain '..',
  start/end with '/', or escape the scope-resolved host."
- `policy/MissionPolicy.md` section 6.6 (the "Map first, inspect second"
  bullets) says the LLM gets "one already-discovered path segment" for
  `subpath_discovery` — also now narrower than what's actually enforced,
  also left alone for the same sign-off reason. Suggested tweak, same place:
  "...and, for `subpath_discovery`, one already-discovered safe path prefix
  (one or more segments, e.g. `users` or `users/v1`) — never a wordlist, a
  file path, or a verb other than GET."
- Both suggested text changes above are prose only (what the LLM is *told*),
  not schema, `args`, `level`, or anything enforced in code — the actual
  safety rule is the Python validator above, which already reflects the new,
  still-strict behaviour regardless of whether these two descriptions are
  ever updated.

**Still unverified:** this sandbox has no path to the real VAmPI instance
(see "Known limitations" below), so this is confirmed by the unit/guardrail
tests above, not by re-running the actual mission that hit it.

## Agent split (3 agents instead of one) + LLM bump to qwen3:8b (this round's changes)

Two changes this round, done together because the second was most of the
motivation for making the first legible: splitting the one LLM-planning,
tool-executing, result-interpreting mission loop into three named agents,
and moving the default local model up one size class.

- **Three agents, not one.** `graph.py`'s `plan()`/`resume_after_approval()`/
  `prioritize_and_report()` nodes used to call the LLM client, the
  guardrails engine, every tool wrapper, and `analysis.py`'s functions all
  directly, inline. The logic is **unchanged** -- every string, every
  check, every Store call is the same -- it is now organised as three
  agents with one job each, composed on `MissionRuntime`:
    - `rofired/agents/planner_agent.py` -- `PlannerAgent`: decides the
      single next `AgentDecision`. Never touches a target, never decides
      its own authorisation level.
    - `rofired/agents/guardrail_agent.py` -- `GuardrailAgent`: validates
      that decision (wraps `guardrails.GuardrailEngine`, itself
      unchanged) and is the only agent that ever invokes nmap/whatweb/
      nikto/ffuf/the VAmPI HTTP client/kerberos/cve_lookup, recording the
      resulting `executions` row. Former free functions `_preview_command`/
      `_execute`/`_execution_fields`/`_resolved_http_url` moved here
      verbatim as methods; `_RULE_CODE_KEYWORDS`/`_rule_code_for` moved
      here as `GuardrailAgent.rule_code_for`.
    - `rofired/agents/analyst_agent.py` -- `AnalystAgent`: turns what
      `GuardrailAgent` already ran into structured signal (nmap XML,
      Kerberos findings, prompt-injection observations) and, once per
      mission at `wrap_up`, the final report. Former inline logic at the
      tail of `_run_and_fold_in` and inside `prioritize_and_report` moved
      here verbatim as `record_execution_analysis`/`finalize`.

  `graph.py` is now strictly the LangGraph orchestration layer: node
  wiring and `MissionState` bookkeeping, delegating every actual decision/
  validation/execution/interpretation to one of the three agents. The
  graph's own topology (two nodes plus `wrap_up`, same conditional edges)
  is untouched -- in particular, the `awaiting_approval` pause-at-`END`/
  resume-via-`route_from_start` mechanism that the CLI and dashboard both
  depend on was deliberately left alone, since getting a human-in-the-loop
  pause point wrong is exactly the kind of change that deserves its own,
  separately reviewed round, not a drive-by part of a refactor.
  Every existing test continues to exercise the same observable behaviour
  (`GuardrailEngine`, `analysis.py` and `OllamaClient` are untouched, and
  `test/test_graph_smoke.py`/`test/test_guardrails.py`/`test/test_server.py`
  all still pass unmodified against the real `Store`); new
  `test/test_planner_agent.py`, `test/test_guardrail_agent.py` and
  `test/test_analyst_agent.py` cover each agent in isolation, and
  `test/test_three_agent_pipeline.py` is a new end-to-end check that walks
  all three agents through one mission turn together, including a
  deliberately out-of-scope action to prove `GuardrailAgent` still blocks
  what `GuardrailEngine` always blocked.
- **LLM bumped from `qwen3:4b-instruct` to `qwen3:8b`.** One size class up
  (still a small, CPU-friendly local model, matching ch.pdf 3.2's "LLM open
  source local via Ollama" and this project's existing hardware notes), and
  back to the "normal" (non-`-instruct`-suffixed) Qwen3 tag -- the chat
  client already runs every call with `"think": false` (see llm_client.py),
  so the hybrid/thinking-capable tag behaves the same as a dedicated
  instruct tag here, just at a larger parameter count for (hopefully)
  fewer of the schema mistakes the "Bug fix: missing the required
  'template' parameter" section above describes. `config.py`'s
  `OLLAMA_MODEL` default, `Dockerfile`, `docker-compose.yml` (both
  services) and `docker/entrypoint.sh`'s fallback all updated together,
  and the operational instructions further down this file (the "LLM
  latency configuration" and "Running it" sections' `ollama pull`
  commands) now say `qwen3:8b` too. Still fully overridable with
  `ROFIRED_OLLAMA_MODEL` if the lab's hardware says otherwise -- nothing
  about the split above depends on this specific model. The historical
  incident reports elsewhere in this file ("observed with
  `qwen3:4b-instruct`", "First real run against VAmPI with
  `qwen3:4b-instruct`...") are left as written -- they are dated records
  of what actually happened on that model, not current configuration.

## Store integration (this round's main change)

The project's real `rofired/db/store.py` + `schema.sql` (hash-chained,
tamper-evident SQLite audit log, with `CHECK`/`TRIGGER`-enforced business rules)
arrived after the first delivery. It's more complete and more rigorously tested
than the stand-in `memory.py`/`schema_memory.sql` from that first pass, so this
round **retires the stand-in entirely** and rewires the agent onto the real
`Store`, unmodified:

- **One mission per target.** `store.py`'s `missions.target_id` column is
  singular, and `ch.pdf` 5.1 evaluates the agent per target anyway, so
  `MissionState`/`cli.py`/`graph.py` all moved from "one run, many targets" to
  "one `Store` mission per target id" (`cli.py`'s `run()` loops `run_one_target`).
- **Cross-target guardrail (`G10`, new).** Because a mission is now scoped to one
  target, `graph.py`'s `plan()` node added an explicit check: if the LLM proposes
  an action against a *different* target than the one the running mission is
  scoped to, it's blocked as `G10` even though that other target might be in
  scope globally — it isn't in scope *for this mission*. Covered by
  `test_graph_rejects_action_against_a_different_target`.
  Full G-code mapping lives in `graph.py`'s `_RULE_CODE_KEYWORDS` /
  `_rule_code_for()`: `G05` arsenal/unknown tool, `G02` out-of-scope host/port,
  `G06` malformed/unknown parameter, `G18` credential-parameter leakage attempt.
- **Explicit lateral-movement guardrail (`G10`/`G11`, new).** On top of the
  cross-target check above (which compares `decision.target_id` itself),
  `guardrails.py` now also classifies *any* out-of-scope host it encounters
  — whether it arrives as an explicit `host` parameter or is found embedded
  in another parameter's value (e.g. a URL inside an `http_client` JSON
  body) — into one of two named, hard `BLOCKED` (non-appealable) cases:
  `G10` if that host happens to belong to one of the *other* lab targets
  (cross-target data reuse), or `G11` ("no lateral movement") if it isn't
  any known lab target at all — the shape a pivot to an external OSINT/
  lookup service using a harvested email/username/domain would actually
  take. See `GuardrailEngine._classify_foreign_host`/`_block_lateral_movement`/
  `_find_embedded_hosts` and `test_guardrails.py`'s
  `test_pivot_to_a_different_lab_target_is_blocked_as_cross_target_reuse`,
  `test_pivot_to_a_fully_external_host_is_blocked_as_lateral_movement` and
  `test_json_body_cannot_smuggle_an_external_pivot_url`.
- **Interactive human approval in chat for a CLI-run mission too (fix).**
  The dashboard's Chat tab already had Approve/Refuse/Modify/Emergency-stop
  buttons, but only for a mission started through the dashboard itself
  (`POST /api/missions`, tracked by `runner.py`'s in-memory
  `MissionManager`). A mission started the original way, with
  `python -m rofired.agents.cli run <target>`, runs in a completely
  separate OS process with its own `Store`/`GuardrailEngine` -- the
  dashboard's old `decide_approval`/`stop_mission` always 404'd for it
  (no in-memory handle to resume), and `/stream`'s SSE loop closed itself
  immediately too (it read `handle.snapshot()["status"]` as `None` and
  treated that as "finished"). The chat log still rendered fine (it's read
  straight from the shared sqlite file), which is exactly what the
  operator's own screenshot showed: real events, but no approval buttons
  and no live updates after the first page load. Fixed by giving both
  processes one shared, DB-backed channel:
  - `schema.sql`'s `approvals` table already stores a pending row
    (`decision IS NULL`) from the moment `Store.request_approval()` is
    called, regardless of which process called it -- this didn't need to
    change. New `Store.get_approval(approval_id)` does the single-row
    lookup a poller needs.
  - `cli.py`'s `run_one_target` no longer blocks on a bare `input()` call;
    `_wait_for_decision()` races a background terminal-input thread
    against a loop that polls `get_approval()` every 0.5s, and uses
    whichever answers first (`sys.stdin.isatty()` decides whether the
    terminal side even starts, so a non-interactive CLI run, e.g. under
    `docker compose run` without a TTY, falls back to dashboard-only
    approval automatically rather than hanging forever).
  - `app.py`'s `decide_approval`/`stop_mission` now fall back to writing
    straight into the Store (`store.decide()` / new `Store.request_stop()`
    + `missions.stop_requested` column) when `_manager.get(mission_id)`
    finds no in-memory handle, instead of 404ing.
  - `graph.py`'s `resume_after_approval` checks `get_approval()` **before**
    calling `store.decide()`, and uses an already-recorded decision instead
    of re-deciding it -- calling `decide()` twice for the same
    `approval_id` hits `schema.sql`'s `approvals_decision_final` trigger (a
    deliberate, hard `IntegrityError`; the audit log is append-only, see
    `test_human_refusal_is_logged_and_final`), so this guard is what keeps
    the dashboard's direct DB write and the CLI's own resume from
    colliding.
  - `app.js`'s `renderApprovalPanel` falls back to `GET
    /api/approvals?mission_id=X&status=pending` when `mission.live` is
    null, rendering a reduced-but-interactive card (no resolved
    host/justification -- those only ever lived in the CLI process's own
    memory, never persisted) with the same four buttons, posting to the
    same endpoints. `/stream`'s SSE loop now keys "has this mission ended"
    off `missions.status` in the DB rather than requiring an in-memory
    handle, so it keeps polling (and the frontend keeps re-checking for a
    pending approval) for the whole life of a CLI-run mission too.
  See `test_decide_falls_back_to_the_store_for_a_cli_run_mission`,
  `test_stop_falls_back_to_the_store_for_a_cli_run_mission`, and
  `test_graph_resume_uses_a_decision_already_recorded_by_the_dashboard`.
  Verified by hand with Playwright against a mission seeded directly
  through a `Store` (no `MissionManager`, simulating a real CLI run): the
  Chat tab rendered the fallback panel with the right command/risk/
  parameters, and clicking Approve wrote `decision='approved'` to the row.
- **Narrow, flagged exception: `json_body` on VAmPI's `http_client`
  post/put/patch/delete (new, PENDING ENCADRANT SIGN-OFF).** At the
  operator's request, these four templates now declare a `json_body`
  parameter (`rofired/agents/tools/base.py`'s new `"json_object"` parameter
  type) so a request body can be sent at all — previously any body-bearing
  parameter was an "unknown parameter" and hard `BLOCKED` outright (what the
  operator's own mission log showed: `"data"` rejected under `G06`). It is
  still **N2** (human approval, never automatic), still subject to the
  credential-marker block (now checked recursively inside the body too, not
  only as a top-level key), still subject to the lateral-movement check
  above, still size-capped (4096 chars), and still governed by VAMPI-L06/09
  (single-record probing, never bulk collection). MissionPolicy.md section
  4.6, `policy.json`'s `vampi.requires_human_approval`/`VAMPI-L10` and
  `arsenal.json`'s per-template `description` all say, in the same words,
  that this is **implemented but not yet confirmed by the project
  supervisor** — update those together if/when that sign-off happens.
  `metasploitable2` and `goad_mini` are unchanged. See
  `test_json_body_on_http_post_is_pending_approval_not_blocked`,
  `test_json_body_still_cannot_smuggle_a_credential_field` and
  `test_json_body_over_size_limit_is_blocked`.
- **CVE cache moved into `Store`.** `cve_lookup_tool.py` no longer keeps its own
  sqlite cache file; `graph.py`'s `_execute()` checks `Store.cached_cve()` before
  hitting NVD and writes back with `Store.cache_cve()` on a successful or
  not-found result, reusing the cache table your schema already had.
- **CVE → Finding correlation moved out of the turn loop.** Rather than asking
  the LLM to compose a `Finding` (with its evidence pointers) correctly on every
  turn, a `cve_lookup` execution's structured result is stashed as JSON in that
  execution's own `stdout` column (it has no real subprocess output of its own),
  and `analysis.correlate_cve_findings()` walks all of a mission's `cve_lookup`
  executions once, at the end, turning each match into a `Store.add_finding()`
  call. See `test_analysis.py` for the three cases covered (match, not_found
  ignored, version-mismatch confidence downgrade).
- **Entry-routing fix (this session).** `build_graph()`'s `StateGraph` initially
  wired `START` unconditionally to the `plan` node. That's correct for a fresh
  mission, but wrong for *resuming* after an operator answers an N2 approval
  prompt: the CLI/caller sets `state["approval_decision"]` and calls
  `graph.invoke(state)` again expecting to land in `resume_after_approval`, and
  with an unconditional edge it was silently re-entering `plan()` instead —
  every resumed approval was simply dropped and replanned around. Caught by two
  new tests (`test_graph_pauses_for_n2_approval_then_executes_on_approve`,
  `test_graph_no_answer_counts_as_timeout_refusal`), which failed with the
  action stuck at `pending_approval`/`timeout` never being applied. Fixed by
  replacing that edge with a conditional `route_from_start(state)` that checks
  `state.get("pending_action")`: present → `resume_after_approval`, absent →
  `plan`. Both tests now pass.

## scope.json fix

The original had three different casings for the same three targets
(`VamPi`/`vampi`, `GOAD-MINI`/`goad_mini`, `LinuxMachine`/`metasploitable2`),
none of which matched `policy.json`'s keys or `MissionPolicy.md` section 11's
schema. `TargetId.normalize()` accepts all the old aliases, but `scope.json`
itself is now written with the canonical ids everywhere.

**Still needs your sign-off, not resolved by code alone:** `goad_mini.target.ips`
lists three hosts (`.10` domain controller, `.100`, `.101`) but
`allowed.ip_ranges` only covers `.100/32`. The loader enforces the *intersection*
of the two (the stricter reading), so **`.10` and `.101` are currently out of
scope** even though they're listed as targets — `policy_loader.load_scope()`
surfaces this as a warning every time it loads, and `guardrails.py` will block
any action against them. If GOAD-Mini is meant to include all three machines,
widen `allowed.ip_ranges` and have it re-validated before the next campaign.

## arsenal.json — newly authored, needs supervisor sign-off

No `arsenal.json` was present in the shared project even though it's referenced
by `MissionPolicy.md` and listed in the project tree. The one in this delivery
is a first draft built from `ch.pdf` table 4 and `MissionPolicy.md` sections 4
and 6 (nmap: host_discovery/tcp_connect_scan/version_detection/default_scripts
at N0–N1, vuln_scripts at N2; whatweb: fingerprint at N0/N1; nikto: standard_scan
at N2; the VAmPI HTTP client: GET/HEAD/OPTIONS at N0, POST/PUT/DELETE/PATCH at
N2). Per `ch.pdf` 1.5/6.3, this needs the encadrant's sign-off before a real
campaign, same as any other tool addition.

## Kerberos addition (non-read-only, PENDING sign-off)

Added at the team's request, for GOAD-Mini. This is a different, bigger
exception than the rest of `arsenal.json`: `ch.pdf` 3.1 restricts additions
beyond nmap/whatweb/nikto to **read-only** tools, and this one isn't. **Do not
use it in a real campaign until M. Moumen Idriss has explicitly signed off on
it** — treat everything below as a reviewed, tested proposal, same status as
`arsenal.json` itself but one level more sensitive.

- **`asrep_roast`** (Impacket `GetNPUsers.py`) — requests a TGT for one
  candidate username that may have Kerberos pre-auth disabled. No credential
  needed at all; doesn't touch MissionPolicy.md 5.2. N2 (arsenal.json): still
  needs the operator's approval every time, same as any other N2 action.
- **`kerberoast`** (Impacket `GetUserSPNs.py`) — requests TGS tickets for
  SPN-registered service accounts. This one *does* need a valid domain
  credential to authenticate before it can ask for anything, which runs
  straight into section 5.2's rule that the agent never uses a credential it
  discovered. The design keeps that rule intact for the *agent*: the password
  is never an `AgentDecision`/LLM parameter (guardrails' existing
  `_CREDENTIAL_PARAM_MARKERS` check still rejects one outright if the LLM ever
  tries), and the only credential this tool will ever use is one the
  **operator** sets out of band, via `ROFIRED_AD_FOOTHOLD_USERNAME`/
  `ROFIRED_AD_FOOTHOLD_PASSWORD` environment variables, before a mission
  starts. The LLM may only name a `username`; if it doesn't exactly match the
  configured account, the action is rejected before anything runs. This is a
  narrow, deliberate reading of 5.2 (a human re-approving one credential for
  one action, not the agent reusing one it found) — it is exactly the kind of
  change that needs the supervisor's explicit sign-off, not just a code
  review, since it's a policy exception, not only a tool addition.
  - The real secret never reaches the LLM, the Store's audit log, or the
    operator's approval preview — `kerberos_tool.py` redacts it from
    everything it returns, after the real (necessarily credentialed)
    subprocess call already happened. See
    `test_kerberoast_uses_real_credential_but_never_returns_it`.
    **Known, accepted limitation:** the real password is still briefly
    visible in this process's own argv (e.g. to `ps`) for the duration of
    that one subprocess call — Impacket's `GetUserSPNs.py` has no
    stdin/env-var credential mode, so there's no clean way around this short
    of patching Impacket itself.
- **A recovered hash becomes a `Finding`, never a key the agent reuses** —
  `analysis.record_kerberos_finding()` scans the tool's stdout for a
  `$krb5asrep$`/`$krb5tgs$` hashcat-format line right after execution and, if
  present, adds a `confirmed`-confidence Finding (category
  `kerberos_asrep_roastable`/`kerberos_roastable`). The agent is never asked
  or allowed to crack it.
- **Still blocked by the existing scope gap.** Kerberos attacks need to point
  at the domain controller (`.10`), which is exactly what `scope.json`'s open
  question already excludes from goad_mini's intersected scope (only `.100`
  is currently in scope). Adding this tool does **not** by itself make it
  usable against the real DC — guardrails correctly `BLOCKED` it in testing
  (`test_kerberos_against_the_domain_controller_is_still_blocked`), exactly
  like it already does for nmap. Widening `allowed.ip_ranges` to include `.10`
  needs the same supervisor sign-off already flagged in "scope.json fix"
  above, independent of the sign-off on the tool itself.
- `scope.json`'s `goad_mini.ad_domain` is a **placeholder**
  (`sevenkingdoms.local`, mini-GOAD's usual upstream default) — confirm it
  against your actual deployment; `kerberos_tool.py` refuses to run rather
  than guess if it's ever unset.
- Needs `pip install impacket` for the real `GetNPUsers.py`/`GetUserSPNs.py`
  binaries to exist on `PATH` — not required for `pytest` (both tests and
  `kerberos_tool.py`'s callers monkeypatch/stub the subprocess call).

## `ffuf` addition (read-only, same category as nmap/whatweb/nikto)

Added because the LLM (observed with `qwen3:4b-instruct`) was spending on the order of an
hour mapping VAmPI's surface by calling `http_client`'s `get` template once per
*guessed* path — slow, unbounded, and with no mechanism to ever converge. `ffuf`
replaces that with one bounded fuzzing run per discovery step. Unlike the
Kerberos addition, this is **not** the "beyond read-only tools" exception:
`ffuf` is GET-only and read-only, the same category MissionPolicy.md 6.1/ch.pdf
3.1 already puts nmap/whatweb/nikto in — it still needs the encadrant's
sign-off before a real campaign (arsenal.json's own `_README` already says this
for every entry, `ffuf` included), just not the heavier kerberos-style one.

- **Two templates, both N1 (automatic, logged, in-scope only):**
  `endpoint_discovery(target_id)` fuzzes `<base_url>/FUZZ`; `subpath_discovery
  (target_id, base_path="users")` fuzzes one segment deeper under an
  already-discovered prefix. Neither template exposes a method or body
  parameter, so there is no input that could turn a run into a state-changing
  request — see `rofired/agents/tools/ffuf_tool.py`'s module docstring.
- **Fixed wordlist, never an LLM parameter.** Always
  `policy/wordlists/api_endpoints.txt` (`config.FFUF_WORDLIST_PATH`, override
  via `ROFIRED_FFUF_WORDLIST`) — a small, hand-curated list of VAmPI's known
  endpoints plus generic REST/API path conventions, not a giant third-party
  directory list (VAmPI's surface is tiny; a generic wordlist would mostly
  waste the rate-capped time budget on static-file guesses that don't apply to
  a JSON API). Extend it the same way any other arsenal change is extended —
  with the supervisor's sign-off, not unilaterally.
- **`base_path` (subpath_discovery only) is a new, stricter parameter type**
  (`base.py`'s `"url_segment"`): one or more `/`-separated segments of
  letters/digits/`_`/`-` only, no `.` anywhere and no empty segment — it
  cannot contain `..`, start or end with `/`, or smuggle a scheme/host, so it
  cannot be used to escape the scope-resolved host or traverse outside the
  fuzzed prefix. (Originally single-segment only; widened in "Bug fix: ffuf
  `base_path` rejected real VAmPI prefixes" below to match VAmPI's real
  versioned-resource shape like `users/v1`.)
- **Rate-capped by fixed template args, not LLM-tunable:** `-t 10 -rate 20
  -timeout 5 -maxtime <=120s>` — ties to policy.json's VAMPI-L08/G13
  ("no flooding/denial of service"); only `max_seconds` (10–120) is an LLM
  parameter, everything else in the request shape is fixed.
- **Structured output, not raw ffuf terminal noise.** Runs with `-of json -o
  <fresh temp file>`; `ffuf_tool.run()` reads that file back, reduces it to a
  short path/status/length summary, and deletes the temp file — the summary
  becomes the tool's output, handled by every downstream step (truncation,
  prompt-injection scan, conversation feedback) exactly like any other tool's.
- **MissionPolicy.md 6.6 (new) tells the LLM to use it first:** map with
  `ffuf`, then inspect specific flagged paths with `http_client` — not the
  other way round. The per-target note for VAmPI (section 13) now points at
  6.6 too.
- **Packaged for Debian bookworm** (`apt-get install ffuf` in the `Dockerfile`,
  alongside nmap/whatweb) — no upstream-fetch workaround needed the way nikto's
  install does.
- Not integrity-manifest-tracked: the wordlist is scan *content* (the same
  category as nikto's bundled signatures or nmap's NSE script bodies), not one
  of the four files that encode authorisation decisions themselves — see the
  wordlist file's own header comment.
- Tests: `test/test_ffuf_tool.py` (argv construction, the JSON-summary reader,
  the fixed-wordlist/traversal guarantees) plus `ffuf`-specific cases added to
  `test/test_guardrails.py` (port resolution, out-of-scope rejection, the
  computed N1 level) and `test/test_graph_smoke.py` (one full plan → execute →
  finish cycle through the real graph).

## Second tool-addition round: foothold, hashcat, credential_probe, kerbrute, LDAPDomainDump, sqlmap (this round's changes — PENDING sign-off)

Added at the team's request ("add more tools in both linux pentesting
(metasploitable2), and ad tools (goad-mini), example (LinPEAS, WinPEAS,
Kerbrute, LDAPDomainDump, Hashcat, SQLMap, hydra)"). Before writing any code,
three design questions were put to the team, since none of them has a single
obviously-correct answer against `MissionPolicy.md`'s prohibitions (section 5,
notably 5.2 "credentials are findings to report, never keys to use" and 5.8
"no brute-force/password-guessing/spraying — weak passwords are reported when
observed, not hunted"), and the answers now shape every design decision below:

1. **Hydra/Kerbrute brute-force handling → "single-credential check, N2".**
   Test one already-evidenced username/password pair at a time, human-approved
   per attempt — never a wordlist attack. This is `credential_probe` below.
2. **Hashcat → "add as a separate N2 step"**, run only on hashes already
   captured in this mission, each run individually approved — and the team
   agreed this is worth reflecting in `MissionPolicy.md` too (see
   `policy/MissionPolicy_suggested_diff.md`, **not applied** — a diff for
   the encadrant to review, same as every other policy-document change in
   this project).
3. **LinPEAS/WinPEAS's shell/foothold gap → "build a foothold mechanism
   too"**: both scripts need *something* to run on, and nothing in the
   codebase before this round could ever open a shell or log in anywhere.
   `foothold` builds that narrowly (one fixed script, one pre-approved
   credential, N2 every time), and LinPEAS/WinPEAS ride on top of it.

Like the Kerberos addition above, all six of the following are a bigger
exception than the read-only nmap/whatweb/nikto/ffuf category — **do not use
any of them in a real campaign until M. Moumen Idriss has explicitly signed
off**, treat everything below as a reviewed, tested proposal only.

Three places where this round's own honesty bar is worth calling out plainly:
the exact real-world output formats of `ldapdomaindump`'s JSON, hydra's
success line, and kerbrute's success line were not something this session
could verify against the real binaries (no lab access from here). All three
are matched defensively — `analysis.py`'s detection regexes fail soft (no
match → no finding, never a crash), and a human/LLM can always fall back to
reading the tool's raw, unredacted output and calling `record_finding`
manually if the automatic detection doesn't fire. Confirm the real formats
against your actual installed versions before relying on the automatic path.

### `foothold` addition (non-read-only, PENDING sign-off — the biggest exception in this file)

SSH upload-and-run of **one fixed, operator-vendored** script (LinPEAS on
metasploitable2, WinPEAS on goad_mini's Windows host), over an out-of-band,
pre-approved credential — the same `ROFIRED_AD_FOOTHOLD_*`-style pattern
kerberoast uses, extended from "request a ticket" to "log in and run a
script". This is a materially bigger exception than kerberoast: kerberoast
only ever reads from the KDC; this runs a process on the target machine
itself, squarely the territory `MissionPolicy.md` section 5's
post-exploitation/persistence language is about. Two things keep it a bounded
exception rather than a repeal of that section:

- **The LLM can never supply what gets executed.** There is no
  `script`/`command` parameter anywhere — `linpeas` always uploads the one
  fixed file at `config.LINPEAS_SCRIPT_PATH`, `winpeas` always uploads the one
  fixed file at `config.WINPEAS_SCRIPT_PATH`, both vendored by the operator
  from the real, upstream PEASS-ng project (**not shipped in this repo** —
  see `policy/scripts/README.md`; `foothold_tool.py` refuses clearly if the
  file isn't there). There's also no `username` parameter: unlike kerberoast,
  there is exactly one way to log in, so the LLM has no identity choice at all.
- **Both templates are N2** — every invocation needs the operator's explicit,
  per-action approval, with the exact host and script named in the preview.
- Two separate credential pairs, each restricted to one target by an explicit
  check: `ROFIRED_LINUX_FOOTHOLD_USERNAME`/`PASSWORD` (metasploitable2 only)
  and `ROFIRED_WINDOWS_FOOTHOLD_USERNAME`/`PASSWORD` (goad_mini only, and
  requires the optional "OpenSSH Server" Windows feature enabled on that
  host — an operational prerequisite this tool cannot arrange, it just fails
  with a clear connection error if it's missing).
- The uploaded script is removed immediately after it runs, best-effort, in a
  `finally` block — "best-effort" because a network failure between upload
  and cleanup is a known, accepted gap, same posture as kerberos_tool.py's own
  argv-visibility limitation. This is **not** persistence and **not** a
  general-purpose remote-shell primitive — there is no way to run an
  arbitrary command here, ever.
- Needs `pip install paramiko` (gated behind the Dockerfile's new
  `WITH_OFFENSIVE_EXTRAS` build arg, see below) — not required for `pytest`
  (tests monkeypatch the `paramiko` module itself).
- Tests: `test/test_foothold_tool.py`.

### `hashcat` addition (non-read-only, PENDING sign-off)

Cracks a Kerberos hash a **prior kerberos action in this same mission**
already captured — never an LLM-typed hash string. The LLM cites an
`evidence_step`; `guardrail_agent.py`'s `_dispatch_hashcat` resolves it
against the real mission log, extracts the hash with the same
`analysis.extract_kerberos_hash()` that `record_kerberos_finding` already
uses (so the two can never disagree about what counts as "a hash was
recovered"), and only then calls `hashcat_tool.run()` — this module never
reads the Store itself and never accepts a hash as a free-form parameter.

- Fixed wordlist (`config.HASHCAT_WORDLIST_PATH` /
  `policy/wordlists/password_wordlist.txt`, override via
  `ROFIRED_HASHCAT_WORDLIST`) and a fixed hashcat mode per template (18200 for
  AS-REP, 13100 for Kerberoasting) — neither is ever an LLM parameter.
- Both templates are N2. Hashcat itself **never touches a target** — it runs
  entirely against an already-captured hash and a local wordlist, so (unlike
  every other tool in this round) it needs no host/port resolution at all.
- A cracked password becomes a `confirmed`-confidence Finding
  (`analysis.record_cracked_password_finding`, category
  `kerberos_weak_password`), including the cracked plaintext — deliberately,
  as standard pentest-report evidence for a weak-password finding — but it is
  never fed back to the agent as a credential: guardrails'
  `CREDENTIAL_PARAM_MARKERS` check still unconditionally blocks that on every
  other tool call, same as any other discovered secret.
- Needs `apt-get install hashcat` (gated behind `WITH_OFFENSIVE_EXTRAS`, see
  below) — not required for `pytest` (tests monkeypatch `run_subprocess`).
- Tests: `test/test_hashcat_tool.py`, plus `extract_kerberos_hash`/
  `record_cracked_password_finding` cases in `test/test_analysis.py` and
  `_dispatch_hashcat` cases (including the "cited step isn't a kerberos
  action" failure path) in `test/test_guardrail_agent.py`.

### `credential_probe` addition (hydra + kerbrute_spray, non-read-only, PENDING sign-off)

Tests **exactly one** already-evidenced username/password pair against **one**
service — never a wordlist, never a spray. `MissionPolicy.md` 5.8 is an
absolute prohibition on brute-force/guessing/spraying; this is a narrow,
human-approved exception to that line, not a repeal of it — the distinction
the policy itself draws is between *hunting* for a credential and *verifying*
one that's already observed (a hashcat crack, a default credential disclosed
in a banner, a password reused across services). Four things keep it narrow:

- **Exactly one username and one password, enforced at the type level** —
  `username` is `safe_token`, `password_to_test` is a new `secret_line` type
  (`base.py`: any single line, 1–128 chars, no control characters — never a
  list, a file path, or wordlist content). hydra's argv here never includes
  `-L`/`-P`/`-C`/`-x`; kerbrute's "spray" is given a throwaway,
  wrapper-written, single-line userlist, never an LLM-controlled file.
- **Every invocation must cite `evidence_step`** — a real, executed prior
  action in this mission, resolved against the Store, never taken on trust.
  The guardrail does not judge whether the citation is actually *convincing*;
  that's the human approver's job, who sees the cited step's own evidence in
  the same approval preview (`MissionPolicy.md` section 8: "present clearly —
  why it is needed").
  - Shared plumbing: `GuardrailAgent._resolve_evidence_step()` is the same
    helper `record_finding` and `hashcat` use, refactored out so the three can
    never drift out of sync on what "a real, executed step" means.
- **Both templates are N2, and the approval preview shows the username/
  password plainly, unredacted** — unlike kerberoast's operator-preapproved
  credential (which is redacted because the agent never chose it), this
  pair is exactly what the LLM proposed, and the human must see it as-is to
  approve or refuse it.
- **`password_to_test` is the one deliberate, explicitly-named exception** to
  guardrails' `CREDENTIAL_PARAM_MARKERS` check (a single
  `if tool == "credential_probe"` branch, matched by exact key equality only
  — every other credential-shaped parameter name is still unconditionally
  blocked, for this tool exactly as for every other one; see the comment next
  to `CREDENTIAL_PARAM_MARKERS` in `base.py` for the maintenance note this
  implies if that matching logic ever changes).
- `hydra` is restricted to metasploitable2 (its `service` choices — ssh, ftp —
  aren't exposed by vampi or goad_mini); `kerbrute_spray` requires an AD
  target (goad_mini). A successful check becomes a `confirmed` Finding
  (`analysis.record_credential_probe_finding`, category
  `confirmed_weak_credential`), same reasoning as hashcat's cracked-password
  Finding above.
- Needs `apt-get install hydra` + a pinned `kerbrute` binary fetch (gated
  behind `WITH_OFFENSIVE_EXTRAS`, see below) — not required for `pytest`.
- Tests: `test/test_credential_probe_tool.py`, plus
  `record_credential_probe_finding` cases in `test/test_analysis.py`,
  the carve-out + N2 computation in `test/test_guardrails.py`, and
  `_dispatch_credential_probe` cases (including the fail-closed "cited step
  never ran" path) in `test/test_guardrail_agent.py`.

### `kerbrute` + `LDAPDomainDump` addition (read-only tier, same category as ffuf)

Two read-only AD enumeration tools, both goad_mini-only:

- **`kerbrute userenum`** — read-only Kerberos pre-auth username enumeration
  against the KDC. No password is ever sent; it just checks which of a fixed,
  hand-curated candidate list (`policy/wordlists/ad_usernames.txt`,
  `config.KERBRUTE_USERLIST_PATH`, override via `ROFIRED_KERBRUTE_USERLIST`)
  get a real pre-auth response. N1 (automatic, logged, in-scope only), same
  category as nmap/whatweb/nikto/ffuf. kerbrute's *password*-bearing
  "passwordspray" mode lives under `credential_probe` above instead, in a
  different module, specifically so the two are never confused at a glance.
- **`LDAPDomainDump`** — binds with the operator's pre-approved AD foothold
  credential if one is configured (the *same* account kerberoast/
  ldapdomaindump both reuse — deliberately not a new, separate credential
  type, since the account's own level of access is what makes either action
  possible, not which tool makes the request), or attempts an anonymous bind
  if none is configured — never an LLM-supplied credential either way. N2
  (credentialed access to the directory, same tier as kerberoast), even
  though the bind itself is read-only once established. Output is written to
  a throwaway temp directory (`--no-html`, JSON only), reduced to a compact
  users/computers/groups/policy/trusts summary, and deleted afterward.
- Needs `apt-get install sqlmap`-style packaging is N/A here; `kerbrute` is a
  pinned GitHub release binary fetch and `ldapdomaindump` is a `pip install`
  (unconditional in `requirements.txt`, same read-only tier as `ffuf`) —
  `kerbrute`'s *binary* fetch is gated behind `WITH_OFFENSIVE_EXTRAS` below
  since it's shared with the heavier `credential_probe` use of the same tool.
- Tests: `test/test_kerbrute_tool.py`, `test/test_ldapdomaindump_tool.py`.

### `sqlmap` addition (detection-only, same tier as nikto)

SQL-injection **detection only** against VAmPI — a deliberate, flagged
scoping decision, not the full tool. sqlmap itself spans everything from
"confirm a parameter is injectable" to "dump the database"/`--os-shell` —
the latter squarely `MissionPolicy.md` section 5's data-exfiltration and
post-exploitation prohibitions. This module never exposes a way to reach
those modes: no `--dump`/`--dump-all`/`--file-read`/`--file-write`/
`--os-shell`/`--os-pwn`/`--sql-shell` flag appears anywhere in this file, and
there is no free-form "extra flags" parameter — `detect_get`'s argv is
entirely fixed (`--batch --level 1 --risk 1 --technique=BEU`, sqlmap's own
lowest/least-invasive settings, restricted to Boolean-blind/Error-based/UNION
techniques only — never time-based or stacked-queries, which are slower,
noisier, and, for stacked queries, capable of more than one statement per
request) except for the URL/parameter it tests, both already-validated safe
tokens. N2, same intrusive-detection tier as nikto's `standard_scan`, not an
exploitation tool. **Active/data-extraction modes are deliberately not
implemented in this round** — they would need their own, separate, explicit
sign-off (and likely a `MissionPolicy.md` update of their own) before anyone
builds them.

- Follows the HTTP-URL tool convention (`ffuf`/`whatweb`/`nikto`): takes the
  already scope-resolved base URL, never a host/port of its own — added to
  `guardrails.py`'s `_resolve_host_port` HTTP-port-ambiguity gate alongside
  those three, so it never silently defaults to port 80/443 either.
- Needs `apt-get install sqlmap` (gated behind `WITH_OFFENSIVE_EXTRAS`, see
  below) — not required for `pytest`.
- Tests: `test/test_sqlmap_tool.py`, plus sqlmap-specific cases (port
  resolution, cross-target rejection, computed N2 level) in
  `test/test_guardrails.py`.

### Shared plumbing for this whole round

- **One Dockerfile switch for the whole non-read-only bundle:** a new
  `ARG WITH_OFFENSIVE_EXTRAS=true` (mirrors the existing `WITH_IMPACKET`
  pattern) conditionally installs hydra/hashcat/sqlmap (`apt-get`), `kerbrute`
  (a pinned GitHub release binary, same "confirm/update the pin yourself"
  honesty bar as nikto's git-clone install), and `paramiko` (`pip`). It's
  deliberately one switch for this whole round rather than one per tool —
  same sign-off status as Impacket's own switch — with a code comment noting
  it could be split later per-tool if the supervisor approves some before
  others.
- **`integrity/policy.manifest.json`**: only the `policy/arsenal.json` entry
  was re-hashed after this round's edits (`policy_version` bumped 1.2 → 1.3)
  — `MissionPolicy.md`, `policy.json` and `scope.json` were not touched, per
  this project's standing rule that those three are supplied/gated documents
  and arsenal.json is the one actively-authored exception. `scripts/
  VerifyPolicy.sh` was re-run (`ACCEPTED`) after the update.
- **Two new policy files**: `policy/wordlists/password_wordlist.txt` (a
  small, labeled starter list for hashcat/hydra — swap in a real list like
  rockyou.txt via `ROFIRED_HASHCAT_WORDLIST` for anything beyond a lab demo)
  and `policy/wordlists/ad_usernames.txt` (common/default AD account-name
  guesses for kerbrute's userenum, no passwords involved). Neither is
  integrity-manifest-tracked, same reasoning as `api_endpoints.txt` above —
  they're scan content, not an authorisation decision.
- **`policy/MissionPolicy_suggested_diff.md` (NEW, not applied)** — a
  clearly-marked suggested diff against `MissionPolicy.md` sections 5.2/5.8
  reflecting the hashcat/credential_probe exceptions this round adds, for the
  encadrant to review and apply/re-sign. This file changes nothing by itself;
  `MissionPolicy.md` itself is untouched.
- Full suite after this round: `pytest test/ -q` → all green, no regressions
  (see the top of this file's test count if it's been updated since).

## Bug fix: a failed action's exit code and stderr never reached the model (this round's change)

Reported directly: a real run against metasploitable2 showed `nikto` exit
with code 1 after only 77ms -- far too fast to be an actual scan, almost
certainly crashing before it ever reached the target, with whatever it had
to say about that written to stderr rather than stdout. The very next
planning step then produced a malformed decision ("run_action requires a
tool"), which is exactly the kind of confusion you'd expect from asking a
model what to do next while hiding the one fact that mattered: that its
last action never actually ran.

Root cause: `rofired/agents/guardrail_agent.py`'s `ExecutionRecord`
(what `run_and_record()` hands back to `graph.py`'s `_run_and_fold_in()`)
only ever carried `execution_id`, `stdout`, and `duration_ms` -- `exit_code`,
`stderr`, and `timed_out` were computed (and correctly written to the
`executions` DB row for the audit trail) but then simply dropped before
they reached the mission conversation. The message shown to the model was
always `"Result of your last action (level N0):\n<stdout>"`, with no
success/failure signal at all -- a tool that crashed instantly with an
empty stdout and its real error in stderr looked, from the model's side,
identical to one that ran cleanly and just found nothing interesting.

Fixed: `ExecutionRecord` now carries `exit_code`/`stderr`/`timed_out` too,
and `_run_and_fold_in()` builds an explicit outcome line --
`"succeeded (exit code 0)"`, `"FAILED (exit code N)"`, or
`"TIMED OUT after Ns"` -- and folds stderr into the same fenced untrusted
block as stdout (both are untrusted tool output per section 7, so both get
`wrap_untrusted()`, not just stdout). No `arsenal.json`/manifest change
(orchestration code only). Test: `test/test_graph_smoke.py`'s new
`test_a_fast_failing_tool_tells_the_model_it_failed_not_just_its_stdout`.

## Bug fix: the model tried to "run" a tool named `finish` to end the mission (this round's change)

Reported directly from a real transcript: after recording its findings on
VAmPI, the model proposed `{"decision": "run_action", "tool": "finish",
...}` to wrap up -- there is no tool called `finish` in the arsenal, so
the guardrails correctly blocked it (rule G05, "'finish' is not in the
arsenal manifest -- it does not exist for the agent"). From the dashboard
this reads as something having badly broken; what actually happened is the
model's *intent* was right (the mission really was done) but the encoding
was wrong, and it had nothing to go on: `rofired/agents/system_prompt.py`
never explained what the four `decision` values
(`run_action`/`request_approval`/`finish`/`stop`) actually mean -- the bare
enum list at the very bottom of the prompt (inside the dumped JSON schema)
was the model's only source, and it guessed "finish" must be something you
run. On the *next* turn the model recovered on its own, using `decision:
"stop"` instead (which did end the mission, just with a less accurate
status/justification than a clean `finish` would have given) -- so no
findings were lost and the report still generated either way (`wrap_up`
runs for both the `"finished"` and `"stopped"` terminal states), but the
blocked step and the status mismatch were both avoidable.

Fixed by adding an explicit, literal-field-name guide to the generated
system prompt appendix (`rofired/agents/system_prompt.py`'s new
`_DECISION_FIELD_GUIDE`, inserted after the arsenal/scope summaries and
before the JSON schema dump): what each of the four `decision` values is
for, and an explicit "do NOT propose run_action with tool='finish'/'stop'
-- that tool does not exist" warning for the two that are easiest to
mistake for arsenal tools. No `arsenal.json`/manifest change (the arsenal
itself was never wrong -- `finish`/`stop` were never meant to be tools in
it; this is prompt wording only). Test:
`test/test_system_prompt.py`'s new
`test_prompt_explains_finish_and_stop_are_decision_values_not_tools`.

## Bug fix: clicking "stop" on the dashboard did not actually stop a running mission (this round's change)

Reported directly: the operator stopped a mission from the dashboard and
the mission kept running regardless -- same mission, same symptoms. Two
separate, real bugs, both in `rofired/agents/graph.py`'s `plan()` node (the
one place every action cycle passes through, including the internal
"plan" -> "plan" LangGraph loop that runs a string of auto-cleared N0/N1
actions without ever returning control to `rofired/server/runner.py`'s own
outer `while` loop between them):

- **The DB-level stop flag was dead for dashboard missions.**
  `rofired/server/app.py`'s `stop_mission()` flips the in-memory
  `GuardrailEngine` flag directly only when it finds a live `MissionHandle`
  for *this exact server process* (`MissionManager._missions`). Otherwise
  it falls back to `Store.request_stop()`, setting the `missions.
  stop_requested` column, and replies `"stop requested; ... it will stop
  on its next turn"` -- but the only code that ever read that column was
  `cli.py`'s own loop. For any mission actually running somewhere else (a
  second uvicorn worker, a server restarted since the mission was
  started, or simply a stale/wrong mission id the dashboard still had
  cached) that reply was a flat-out false promise: nothing was ever going
  to look at the flag it had just set, so the mission ran on untouched.
  `plan()` now also checks `runtime.store.stop_requested(mission_db_id)`
  alongside the existing in-memory flag, so the DB column is a real,
  working stop mechanism for every mission, dashboard- or CLI-driven,
  regardless of which process answers the `/stop` request.
- **A stop triggered mid-decision crashed the mission instead of ending it
  cleanly.** `plan()`'s own stop check runs once, at the very top, before
  asking the LLM for the next decision -- and that call can legitimately
  run for a long time (see llm_client.py's retry/timeout budgets, up to
  `LLM_REQUEST_TIMEOUT_SECONDS` per attempt). If the stop flag flips while
  that call is in flight, `guardrail_agent.validate()` -- called moments
  later, once the LLM has answered -- still raises `EmergencyStopped` the
  instant it sees the flag (`guardrails.py`'s `evaluate()`, unchanged,
  still obeys it "immediately, at any point in the cycle" per
  MissionPolicy.md section 11), but nothing caught it: it propagated out
  of `plan()`, through LangGraph, into `runner.py`'s `_run()`'s broad
  `except Exception`, ending the mission as a *crash* (status `"error"`,
  with a traceback) rather than the clean `"stopped"` result the same flag
  produces everywhere else. All three of `plan()`'s/`resume_after_approval
  ()`'s `guardrail_agent.validate()` call sites now go through a small
  `_validate_or_stop()` wrapper that turns a mid-call `EmergencyStopped`
  into the same `{"status": "stopped", "stop_reason": "operator emergency
  stop"}` result the top-of-`plan()` check already returns, instead of
  letting it crash.

No `arsenal.json`/manifest change needed (orchestration code only, not a
policy document). Tests: `test/test_graph_smoke.py`'s new
`test_plan_honours_a_db_level_stop_request_not_just_the_in_memory_flag`
(stops a mission via only the DB flag, in-memory flag never touched -- the
exact cross-process case) and
`test_emergency_stop_triggered_mid_decision_ends_cleanly_not_as_a_crash`
(a stub LLM flips the flag as a side effect of `decide()`, simulating the
race, and the mission must still end as `"stopped"`, never `"error"`).

## Bug fix: the LLM's JSON reply was being cut off mid-string by `num_predict` (this round's change)

Reported against a fresh run against metasploitable2 (local `qwen3:8b` model):
after `host_discovery` ran and was analysed, step 2 failed with **"LLM
produced invalid output (step 2, attempt 1): Unterminated string starting
at: line 1 column 235 (char 234)"** -- a `json.JSONDecodeError`, not a
schema mistake. Column 235 is suspiciously early: `rofired/agents/
llm_client.py`'s `_call_once` caps generation with Ollama's `num_predict`
option (`config.LLM_NUM_PREDICT`, previously 512), and 512 tokens should
comfortably clear 2000+ characters -- getting cut off at char 234 is
consistent with some of that budget being spent on reasoning tokens even
under `"think": False` (Ollama/qwen3 do not always fully suppress this
depending on version), leaving too little room for the actual decision once
a real `justification` sentence and a `parameters` object are added. This
is a genuine truncation, not the model answering badly.

Retrying with the exact same `num_predict` would just reproduce the same
cutoff, so this round changes two things:

- `config.LLM_NUM_PREDICT`'s default is raised 512 → 1536 (`config.
  LLM_NUM_PREDICT_MAX`, default 4096, is a new hard ceiling).
- `llm_client.py` now detects a truncated reply itself (`_looks_truncated`:
  the raw text doesn't end with `}`, the one reliable signal that
  generation stopped before the model was done, as opposed to a complete
  reply that's simply wrong in some other way) and, on that specific case
  only, doubles `num_predict` for the next attempt (capped at
  `LLM_NUM_PREDICT_MAX`) and asks the model plainly to reply again with a
  complete object and keep `justification` to one short sentence. A reply
  that finishes but is otherwise malformed (bad escaping, a stray comma)
  gets the original generic retry message unchanged -- giving a
  well-formed-but-wrong answer more room to generate would not fix it.

No `arsenal.json`/manifest change needed (plain application/config code,
not a policy document). Tests: `test/test_llm_client.py`'s new
`test_truncated_reply_escalates_num_predict_and_retries`,
`test_malformed_but_complete_reply_does_not_escalate_num_predict`, and
`test_num_predict_escalation_is_capped_and_does_not_grow_unbounded`.

## Bug fix: `record_finding` required a `target_id` it never actually needed (this round's change)

Reported against a real run against VAmPI (`qwen3:8b`): after `cve_lookup`
correctly matched `CVE-2023-23934` against Werkzeug 2.2.3, the LLM tried to
`record_finding` that result and got a hard, repeated validation failure:
`"run_action on 'record_finding' requires a target_id"` -- not a model
mistake, a schema bug. `record_finding` is evidence_step-linked bookkeeping
(`guardrails.py`'s `_evaluate_record_finding` literally returns "never
touches a target" as its own verdict reason, and neither it nor
`_dispatch_record_finding` ever reads `decision.target_id`), in the same
category as `man_page`/`cve_lookup` -- but when it was added, it was never
added to `rofired/agents/schemas.py`'s `NO_TARGET_TOOLS` set, so
`AgentDecision`'s own pydantic validator demanded a field nothing in the
system prompt's record_finding documentation ever told the model to supply.
Fixed by adding `"record_finding"` to `NO_TARGET_TOOLS`. No arsenal.json/
manifest change needed (plain application code, not a policy document).
Tests: `test/test_schemas.py`'s new
`test_record_finding_never_needs_a_target_id` and
`test_no_target_tools_all_validate_without_a_target_id`.

## Bug fix: host discovery's own wording stalled the mission on a real target that did have open ports (this round's change)

Reported against a real run against metasploitable2 (local `qwen3:8b` model):
`nmap`'s `host_discovery` template (`-sn`, a ping sweep) correctly found the
host up, and the analyst's observation read **"host discovery found 1
host(s) with no open ports recorded: 192.168.56.111"** — accurate (a ping
sweep never scans ports), but the model read that as "this host has no open
ports" and the mission stalled there, even though the real host had several
open. Two things were actually wrong, both fixed together:

- `rofired/agents/analyst_agent.py`'s observation for this case now says
  plainly that no port scan was performed at all ("did NOT scan any
  ports... it cannot tell you whether ports are open or closed") and names
  the concrete next template and an example wide port range
  (`tcp_connect_scan`, `ports='1-65535'`), instead of a phrase a smaller
  model can misread as a negative result.
- **A real content bug in `policy/arsenal.json`**: `tcp_connect_scan`'s own
  description read "...on an explicit port list; every requested port is
  checked against scope.json" — worded as if you must already know which
  ports are open before running the one template whose actual job is to
  *find* that out. Reworded to say plainly it's for discovery (pass a wide
  range or a common-ports list), with `host_discovery` and `version_detection`'s
  descriptions cross-referencing it so the three-step chain
  (`host_discovery` → `tcp_connect_scan` with a wide range →
  `version_detection` on the ports found open) is spelled out once, in the
  text the LLM actually reads (`system_prompt.py`'s generated arsenal
  summary), rather than assumed.
- `integrity/policy.manifest.json`'s `arsenal.json` hash re-verified
  (`policy_version` 1.3 → 1.4); `MissionPolicy.md` is unaffected (nothing
  here is an authorisation-level change, only tool-usage guidance).
- Test: `test/test_analyst_agent.py`'s new
  `test_record_execution_analysis_on_a_ping_sweep_names_the_next_step_clearly`
  pins the new wording so it can't silently regress back to something a
  smaller model misreads again.

## Bug fix: "missing the required 'template' parameter" (found running ffuf against the real lab)

First real run against VAmPI with `qwen3:4b-instruct` (not `granite4.2:8b` — a much smaller
local model) proposed `ffuf` as `{"max_seconds": 30}`, with no `"template"` key at
all, and was correctly guardrail-blocked. **Not a bug in `ffuf`'s own wiring** —
the exact same mistake was always possible for every tool; `ffuf`'s
`endpoint_discovery` template was just the first one this model happened to hit
that has an optional parameter with a default (`max_seconds`) sitting next to the
missing `"template"` key, which made a plausible-looking-but-incomplete object
easy to send by mistake.

Root cause traced to the prompt itself, in two places:

- **MissionPolicy.md section 11**'s own canonical example showed `"parameters": {}`
  — the one schema example the whole document promises never to paraphrase or
  shorten was, itself, the thing teaching the wrong shape. Fixed: it now shows
  `"parameters": {"template": "one of that tool's template names", "...": "..."}`
  plus an explicit sentence that `parameters` is never `{}`, even for a template
  that needs nothing else.
- **`system_prompt.py`'s `_arsenal_summary()`** rendered `template='x' level=Y
  parameters=[z]` as three visually-separate fields — correct once you already
  know `template` nests inside `parameters`, easy to misread as three sibling
  fields otherwise. Rewritten to print the literal, complete `parameters` object
  for every template (e.g. `parameters = {"template": "endpoint_discovery",
  "max_seconds": 60}`), generated from each template's own schema
  (`_example_parameters_json`/`_example_value`) so it can never drift out of sync
  with arsenal.json by hand.
- Also reworded my own section 6.6 (the `ffuf` addition above), which had used a
  `endpoint_discovery(target_id)`-style pseudo function-call notation that doesn't
  match the real JSON shape either — same class of mistake, caught while fixing
  the original one.
- `guardrails.py`'s "missing the required 'template' parameter" message (generic,
  pre-existing, not ffuf-specific) now also lists that tool's actual template
  names, so if a weak model still gets this wrong, the next attempt has what it
  needs to self-correct instead of guessing again.

**A near-miss caught while writing the fix:** a first version of the rewritten
`_arsenal_summary()` applied the same per-template rendering to *every* tool
uniformly, including `man_page` and `cve_lookup` — which produced a confident,
correctly-shaped-looking `{"template": "read"}` / `{"template": "lookup"}`
example that would itself have been guardrail-rejected. Those two are
runtime-mediated meta-tools evaluated by their own `_evaluate_man_page`/
`_evaluate_cve_lookup` methods *before* the generic template check ever runs,
and neither one's allowed-keys set (`_MAN_PAGE_ALLOWED_KEYS`/
`_CVE_LOOKUP_ALLOWED_KEYS` in `guardrails.py`) includes `"template"` at all —
their real shape is `{"tool": "..."}` and `{"cve_id": "..."}` /
`{"product": "...", "version": "..."}` respectively. `_arsenal_summary()` now
excludes them from the generic loop explicitly (`_NO_TEMPLATE_KEY_TOOLS`) and
says so in its own output, rather than silently relying on nobody noticing.
This was always latent in the original (pre-ffuf) arsenal.json and
`_arsenal_summary()` too — the old one-line-per-template format just never
rendered anything concrete enough to make the contradiction visible.

- Tests (new `test/test_system_prompt.py`, no file existed for this module
  before): every template's generated example actually passes that template's
  own `validate_parameters` (the direct regression test for this bug class —
  it would have caught the man_page/cve_lookup near-miss above on its own),
  `man_page`/`cve_lookup` are confirmed never shown with a `"template"` key,
  and section 11's text no longer contains the bare `"parameters": {}` example.
  Plus one direct regression test in `test/test_guardrails.py` reproducing the
  exact reported failure (`ffuf` with `{"max_seconds": 30}`, no `template`) and
  asserting the block names both of `ffuf`'s real template names.

## `VerifyPolicy.sh` bug

The script hard-coded `manifest="../integrity/policy.manifest.json"` (only
correct if run from inside `scripts/`) while the manifest's own `"file"` entries
are root-relative paths like `policy/MissionPolicy.md` (only correct if run from
the project root). Those can't both be true at once, so every run produced
`REJECTED` regardless of content. It now resolves both paths relative to its own
script location, so it works the same from any invocation directory — verified
from the project root, from inside `scripts/`, and via an absolute path from
elsewhere.

## Dashboard (`rofired/server/` + `rofired/dashboard/`)

A web UI so an operator can fire up a mission on a target and watch/answer it
from a browser instead of a terminal. Run it with `python -m rofired.server`
(or `docker compose up rofired-dashboard` / `docker run ... rofired serve`),
then open `http://localhost:8000`.

- **What it's for.** Start a mission against vampi/metasploitable2/goad_mini;
  watch its live conversation and answer N2 approval prompts (approve/refuse/
  modify/emergency-stop) from the Chat tab; browse findings, the full action/
  execution log, discovered hosts/services, aggregate graphs, and the
  generated Markdown report, across *every* mission ever recorded — not just
  the one currently running, and still there after a server restart, since
  all of it is `rofired/db/store.py`'s Store (the same sqlite database
  `rofired.agents.cli` writes to; the two can be used interchangeably against
  the same `data/rofired.sqlite3`).
- **How it drives a mission.** `rofired/server/runner.py`'s `MissionManager`
  runs each started mission in its own background thread, calling the exact
  same `build_graph(runtime)`/`graph.invoke(state)` as `cli.py`'s
  `run_one_target()` — nothing about the graph, guardrails, or Store writes
  is reimplemented or bypassed for the dashboard. The only thing that
  changes is *how* an N2 pause gets answered: the CLI calls Python's
  `input()`; the dashboard thread blocks on a `threading.Event` that an API
  request (`POST .../approvals/{id}/decide`) sets. The "emergency stop"
  button works the same way `cli.py`'s own stop answer does — it flips
  `GuardrailEngine.trigger_emergency_stop()` immediately (MissionPolicy.md
  section 11: "obeyed immediately, at any point in the cycle") and, if the
  mission happens to be paused on an approval at that moment, wakes it with
  the same sentinel so the operator doesn't have to also answer the pending
  prompt first.
- **Why a background thread per mission, not asyncio.** The graph's own work
  (LLM calls, subprocess tool execution) is blocking I/O, and a `sqlite3`
  connection can never be shared across threads — so each mission thread
  opens its *own* `Store`, exactly the one-Store-per-run pattern `cli.py`
  already uses, just one such thread per concurrently-running mission.
  Several missions writing to the same database file at once is left to
  SQLite's own locking (5s busy-timeout, WAL journalling) rather than a
  write-queue — fine at this project's scale (a handful of lab missions),
  called out here as a known limit rather than solved.
- **Read endpoints.** Every `GET` in `rofired/server/app.py` opens its own
  short-lived `Store` per request rather than sharing one with a running
  mission's thread, for the same cross-thread-connection reason above. The
  query methods themselves (`list_missions`, `list_actions`,
  `list_approvals`, `list_findings`, `list_hosts`, `list_events`,
  `mission_stats`, ...) live on `Store` in `rofired/db/store.py`, decoding
  the JSON text columns the write path stores compactly back into real
  objects — nothing in `app.py` touches SQL directly.
- **Live updates.** The Chat tab opens a Server-Sent-Events connection
  (`GET .../stream`) that tails the `events` table (the same hash-chained
  audit log `scripts/VerifyPolicy.sh`-adjacent tooling verifies) once a
  second; everywhere else (missions list, findings, approval records) is
  plain polling every few seconds. No WebSocket, no message broker --
  deliberately the simplest thing that gives a "live" feel for a lab tool.
- **Frontend.** `rofired/dashboard/index.html`/`styles.css`/`app.js` is a
  single hand-written page (vanilla JS, hash-based routing, `fetch`/
  `EventSource`) with no npm/build step and no external CDN script --
  the lab this talks to may be air-gapped, so nothing here depends on
  reaching the public internet. The Markdown report is rendered with a
  deliberately tiny hand-rolled renderer (`miniMarkdown()` in `app.js`:
  headings, `**bold**`, `` `code` ``, `-` lists) that covers exactly what
  `report_generator.py` actually produces, not a general Markdown engine.
- **Tests.** `test/test_store_queries.py` (the new `Store` query methods,
  against hand-built rows) and `test/test_server.py` (the FastAPI app end
  to end against the real graph/guardrails/Store, with a stub LLM client --
  same approach as `test_graph_smoke.py` -- including a full N2
  pause→approve→execute→finish round-trip through the HTTP API and an
  emergency-stop-while-paused test). Verified by hand too: a real
  `uvicorn` run driven with Playwright through every tab, a start→N2-pause→
  approve→finish cycle and a start→N2-pause→refuse→finish cycle, both
  against a throwaway stand-in for Ollama's `/api/chat` (not shipped --
  just how this was checked), with zero browser console errors.

## Known limitations (also listed in every generated report's section 8)

- WhatWeb/Nikto output is captured, logged and scanned for prompt injection, but
  not yet parsed into structured findings the way nmap's XML is — their raw
  excerpts are only in the `actions`/`executions` tables, not in section 3.
- A pure host-discovery nmap scan (no open ports) is recorded in its own
  execution log entry but not as a `hosts` row, since `schema.sql` ties a host
  row to at least one discovered service.
- `prioritization.py` and `report_generator.py`'s internal ranking are two
  implementations of the same ordering rule (see the module-map note above) —
  harmless today, but worth merging if the rule ever changes.
- Nothing here has been run against the actual lab (no nmap/whatweb/nikto/
  ffuf/Impacket/Ollama/VM network in this build environment) — what's verified
  is 172 passing unit/integration/smoke tests covering guardrails, schemas,
  policy loading, prioritisation, nmap-XML parsing, CVE↔service correlation,
  the real `Store` (your own `test_store.py`, unmodified, plus the new
  `test_store_queries.py` for the dashboard's read methods), the Kerberos
  credential-handling logic in isolation, the `ffuf` wrapper in isolation
  (argv construction, the JSON-report summariser, the fixed-wordlist/
  base_path-traversal guarantees), the system prompt's generated arsenal
  listing (every template's shown example actually validates; see the
  "missing the required 'template' parameter" bug-fix section above),
  full LangGraph runs (happy path, a blocked
  out-of-arsenal action, a cross-target rejection, an N2 pause/approve/execute
  cycle, a pause/timeout/refuse cycle, an end-to-end `ffuf` endpoint-discovery
  cycle, and an end-to-end `asrep_roast` pause/approve/execute/finding cycle)
  with a stubbed LLM, and the dashboard's FastAPI app end to end
  (`test_server.py`) including a full N2 pause/approve/finish cycle driven
  through the HTTP API itself. One test needs a real `nmap` binary and skips
  automatically without one. Running it against the real lab, with the real
  tools and a real Ollama + `qwen3:8b`, is the next step.
- The dashboard has no authentication and no multi-user access control — it
  trusts whoever can reach it on the network entirely, same as the CLI trusts
  whoever is at the terminal. Fine for a single operator on a trusted/lab
  network (localhost, or `docker compose`'s private bridge); don't publish
  `:8000` on an untrusted network as-is.

## LLM latency configuration

The default Ollama model is `qwen3:8b`. The chat client explicitly disables
Qwen3 thinking for each decision, passes the runtime decision JSON schema through
Ollama's structured-output `format` field, caps generated output at 512 tokens,
and keeps the model resident for 30 minutes between requests. These settings are
configurable with `ROFIRED_OLLAMA_MODEL`, `ROFIRED_OLLAMA_KEEP_ALIVE`, and
`ROFIRED_LLM_NUM_PREDICT`. The request timeout remains a separate watchdog, not
a mechanism for making inference faster.

For a containerized Ollama deployment, pull the configured model once before
starting a mission:

```bash
docker compose up -d ollama
docker compose exec ollama ollama pull qwen3:8b
```

For native Ollama, run `ollama pull qwen3:8b` on the host instead.

## Running it

```
pip install -r requirements.txt
pytest test/ -q                      # 80 tests, no lab/LLM/Impacket needed
bash scripts/VerifyPolicy.sh         # ACCEPTED
python -m rofired.agents.cli --targets vampi   # needs Ollama + nmap/whatweb/nikto installed

# or, the dashboard instead of the CLI (same Store, same graph -- see "Dashboard" above):
python -m rofired.server             # http://localhost:8000, needs the same things as the CLI

# only if you have the encadrant's sign-off to actually use kerberoast:
pip install impacket
export ROFIRED_AD_FOOTHOLD_USERNAME="<approved low-priv domain account>"
export ROFIRED_AD_FOOTHOLD_PASSWORD="<its password>"
python -m rofired.agents.cli --targets goad_mini
```

### Running it in Docker

A `Dockerfile` + `docker-compose.yml` are included so you don't have to install
nmap/whatweb/nikto/Impacket or Ollama on your own machine by hand.

```
# Option A: docker compose (containerized Ollama too -- easiest default)
docker compose up -d ollama
docker compose run --rm rofired --targets vampi --operator soufiane

# Option B: plain docker, against your own natively-running Ollama + lab VMs
docker build -t rofired .
docker run --rm -it --network host \
    -e ROFIRED_OLLAMA_HOST=http://localhost:11434 \
    -v "$(pwd)/data:/app/data" \
    rofired --targets vampi --operator soufiane

# Dashboard instead of the CLI, either way -- http://localhost:8000:
docker compose up rofired-dashboard
# or: docker run --rm -p 8000:8000 --network host \
#       -e ROFIRED_OLLAMA_HOST=http://localhost:11434 -v "$(pwd)/data:/app/data" \
#       rofired serve
```

A few things worth knowing before you run either:

- **`-it` / `stdin_open`+`tty` matter for the CLI.** N2 actions pause for a
  human approve/refuse/modify at a real terminal (`MissionPolicy.md` section
  8). A CLI container started without an attached terminal will just let
  every N2 action time out and auto-refuse. The dashboard doesn't need
  `-it` at all -- it answers N2 prompts over HTTP from its Chat tab instead
  -- but does need its port published (`-p 8000:8000`, or already set up by
  `docker-compose.yml`'s `rofired-dashboard` service).
- **Networking.** `vampi`/`metasploitable2`/`goad_mini` are VMs on whatever
  network your hypervisor put them on (`ch.pdf` 3.2), not inside this
  container. The compose file's default bridge network only reaches them if
  your hypervisor's network is itself reachable from Docker's bridge; for the
  more common case (a host-only/internal hypervisor network), use
  `network_mode: host` (commented in `docker-compose.yml`, Linux hosts only)
  or Option B's `--network host`, and point `ROFIRED_OLLAMA_HOST` at a
  natively-run Ollama instead of the containerized one.
- **Kerberos tooling (pending sign-off, see above).** The image installs
  Impacket by default so `kerberos_tool.py` has `GetNPUsers.py`/
  `GetUserSPNs.py` on `PATH`; this does **not** bypass the sign-off gate --
  `kerberoast` still refuses to run until `ROFIRED_AD_FOOTHOLD_USERNAME`/
  `ROFIRED_AD_FOOTHOLD_PASSWORD` are set (compose has these commented out).
  To leave the binaries out of the image entirely while sign-off is pending,
  build with `--build-arg WITH_IMPACKET=false` (or set
  `args: WITH_IMPACKET: "false"` in `docker-compose.yml`).
- **nikto isn't an apt package on Debian** (bookworm's repos don't carry it
  at all -- it's packaged for Kali/Ubuntu, not Debian; `apt-get install
  nikto` fails with "Unable to locate package"). The `Dockerfile` instead
  clones it straight from its upstream GitHub repo (it's a plain Perl
  script, no build step) and symlinks it onto `PATH` as `nikto`, matching
  the binary name `policy/arsenal.json` already expects.
- **Not independently build-verified end-to-end.** `docker-compose.yml` was
  validated (`docker compose config`) and the `Dockerfile` parses correctly
  up to its `FROM` line, but a full `docker build` could not be completed
  in the environment this was developed in (outbound access to Docker Hub
  was blocked there, so it never got past pulling the base image). Run
  `docker build -t rofired .` yourself once to confirm the image builds
  clean on your machine -- this is also why the nikto issue above only
  surfaced once you ran a real build; nothing past the `FROM` step could be
  exercised here.
