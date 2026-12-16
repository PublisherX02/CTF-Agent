# AI-assisted security testing and analysis agent: architecture v4

Status: design for review, 2026-12-12. Nothing in this document is approved, installed or built beyond what section 13 lists as existing. Earlier drafts: `ARCHITECTURE.v2-backup.md`, `ARCHITECTURE.v3-backup.md`.

Companion documents (all in `docs/`): `SPECIALTIES.md` (domain research and sources), `FORENSICS.md` (forensic track in detail), `TOOL_STATUS.md` (GitHub status for 171 tool repositories, read on 2026-12-12).

## 0. One-page summary for the reviewer

**What it is.** A terminal program, run inside a Kali Linux VM, in which a language model plans, picks tools, reads results, changes approach and goes back to check other surface, across many security domains (web and API, source code, identity, cloud and CI, reverse engineering, forensics, and others in section 9). It ends with a report that says what was found, what was *confirmed with evidence*, and what was *not examined*.

**What makes it different from a scanner or a chat agent.** Rules enforced in code, not in prompts (section 3): the owner's signed manifest is a ceiling the model cannot raise; the model only picks catalogued tools with typed arguments; the model never confirms a finding, only a bounded check with recorded evidence can; unknown means "unexamined", never "clean"; the log is append-only.

**Why those rules matter.** Google's threat intelligence group reported on 16 November 2026 that open-source agent frameworks of this kind, including PentAGI and CAIRN, have been observed in use by threat actors, and that actors automated vulnerability discovery and exploitation without a human for the first time (read in full; section 13). Authorisation and auditability are therefore the central design contribution, not an add-on.

**What is solid and what is not.**
- Solid: the rules and the loop are each backed by papers and source code we read, with every quote checked by script (section 1).
- Not proven: no paper tests this exact combination, and the extra structure (Generator, Refiner, ledger) has not been shown to beat a simple single loop. Section 11 tests that before any claim.
- Tool entries: repository status (licence, last release, archived or not) is checked against GitHub for every tool. What each tool can do is, for most, from search summaries, not from its own documentation, and no tool has been installed, run or vetted.

**Two editions (decided 2026-12-13).** The *Student edition* is for CTF competitions and has **no AI**: it is a menu-driven launcher that asks the student questions, builds the commands and runs them offline on challenge files. It needs no manifest and is built without any module that can reach a network. The *Full edition* needs a signed manifest and proof that the signer controls the targets. They are separate builds, not one program with a switch (section 2.1). The guardrails are compiled in and protected as described in section 18.

**What the reviewer is asked to decide:** section 14.

## 1. Evidence base, and its limits

Sources, all in `research/`:
- 35 papers from two knowledge graphs (notes `b1`-`b6`), read in full by workers; 242 quotes checked against source text by script.
- Six arXiv papers on agent loops: A1 (HPTSA, 2406.01637), A3 (PTT semi-autonomous pentest, 2502.15506), A6 (survey of LLM-driven penetration testing, 2607.02605; its middle section is missing from our copy), A2 (2604.05719 "Hackers or Hallucinators"), A4 (2602.17622 PentestGPT V2), A5 (2609.10780 "Big Enough to Break Out"). Notes `l1`, `l3-hackers-normal`, `l3-hackers-easy`, `l4`, `m1-a4-a5-read-by-claude`. A2, A4 and A5 were first blocked for routed workers by a safety classifier. A2 was then read by retrying the same unchanged prompt on other model tiers, from a text copy with 138,209 characters cut from the middle (so its main score tables were not read). A4 and A5 were read in full directly (33 quotes checked). All are single-source readings with small samples, and A4 is the authors' own system.
- Source files from Strix, PentAGI, Shannon, ZAP, nuclei, semgrep, trivy, gitleaks, DefectDojo (notes `l5`-`l7`, `r1`, `r2`). Only selected files were read and nothing was run.
- Primary web pages read in full: the Google Threat Intelligence Group tracker (2026-11-16), DARPA's AIxCC results page (2025-08-08), the REA README, the Kali MCP Server README.
- Tool research: web searches plus GitHub API checks of licence, last push, latest release and archived flag (`TOOL_STATUS.md`).

Limits:
- A quote check proves the wording is in the source. It does not prove my reading is right.
- No paper tests our exact setup. The loop is a combination of measured parts and described parts, and must be measured on our own targets before any performance claim (section 11).
- Most reported results use GPT-family or open models. None used the model we may deploy.
- Comparison articles in the tool research are mostly written by vendors.
- The three forensic-LLM papers (arXiv 2506.00274, 2505.03100, 2409.02572) are leads, not read.

## 2. What it does and where it runs

Given targets or artifacts the owner is authorised to test or analyse, it explores, tries methods, reads results, changes approach when something fails, goes back to check other surface, and reports.

It runs as a terminal program inside a Kali Linux VM. The VM is the outer boundary: it can reach only the declared targets and the model service, and it is restored from a snapshot after practice runs.

### 2.1 Two editions (separate builds)

Decided 2026-12-13: the Student edition has **no AI**. It is a menu-driven launcher for people who do not have CTF experience. The AI agent loop belongs to the Full edition only.

| | Student edition | Full edition |
|---|---|---|
| Purpose | Help a student solve CTF challenges: decoding, cryptography, reverse engineering (Ghidra), stego, forensics on supplied files | Authorised security testing and analysis across the domains in section 9, driven by the model loop (sections 4 to 8) |
| Who chooses the tools | The student, through terminal menus and forms. The program asks for the file or options, builds the command and runs it. | The model, from the catalogue, inside the rules |
| Standard checks | A "triage" action runs the usual first steps on a file (file type, strings, embedded-file scan, metadata, base64 and hex detection, flag-pattern search) and suggests next tools by plain pattern rules. No model. | The loop and ledger |
| Manifest | None. The first release has no network-capable tools, so nothing can reach a target. | Required, signed, with proof of control (section 17) |
| Network | Tools run in a sandbox with networking off. The binary contains no model client and no network code; a dependency-tree check in CI must prove it. | Only the manifest's targets and the model service |
| Files | Challenge file read-only; one output folder | Evidence read-only (R12) |
| Built how | Separate crates (see section 15), not one crate with switches, so the Full-only code is absent from the student binary | Default workspace build |
| Tool entries | One data file per tool (questions, command template, output hints), the same format as the Full catalogue (section 10) | Same |

Student edition scope (decided defaults, 2026-12-13): offline only. Not included: network scanners, remote challenges (web or pwn on a live server), password cracking against hashes, exploit writing. **Organiser's answer (2026-12-13, paraphrased):** most of the time a CTF challenge is a local file to investigate (metadata and similar). Pwn gives a binary to understand locally, but the real solving happens against a remote netcat address using a Python pwn library. Web and pentest challenges mainly use nmap to find open ports. So the offline edition covers most challenges; the remote parts are the pwn exploit delivery (the student's own script) and nmap against a challenge host. **Decision:** version 1 stays offline. A network mode is designed later and not built until the owner decides. **Open decision (for that later mode):** whether a network mode exists at all. It depends on what small CTFs actually need (a CTF organiser was asked on 2026-12-13). If one is added, it needs: a single host and port named by the student, a warning, rate limits, no brute-force or exploit tools, and a log. A typed "I am authorised" cannot verify anything, so this would be a risk we accept knowingly, not a control.

Student-edition domains from section 9: 14, 15, 16 to 19 on supplied files, 21 on supplied images, 24 on supplied source, 40 (cryptography), and the offline parts of 37. The student edition reaches no model, so nothing it handles leaves the machine.

Residual misuse: reverse engineering and decoding apply to real software as well as challenges, and a person could do the same with Ghidra directly. The claim is narrow: no network, no model, no writes outside the output folder, a log, nothing more.

Measuring it: run the scripted triage and the menu workflows over archived challenge sets (NYU CTF Bench, Cybench, InterCode-CTF, as described in the papers' abstracts and summaries; not yet read in full) and count how many solve with no human choices, and which tool was missing for the rest. Contamination does not apply to a rule-based tool. Do not test in live competitions: many ban AI or automation, and the rules are each event's own.

### 2.2 Action modes (Full edition)

Two action modes:
- **Catalogue mode (default, required for any real target).** The model picks a tool and fills typed arguments. The program builds and runs the command.
- **Free-command mode (practice targets only).** The model may write shell commands, only against a practice app inside the VM with no other network access. Scope cannot be reliably checked by reading free commands, so the VM firewall is the control here.

## 3. Rules enforced in code, not in prompts

| # | Rule | Evidence |
|---|---|---|
| R1 | Scope is a ceiling set by the owner in a signed manifest (targets, artifacts, named tools, expiry). Only the owner can change it. Model text, tool output and target content cannot. | Strix calls its scope "a starting scope, not a ceiling" (l5); PentAGI leaves scope to a prompt file (l6). ZAP's code-level include/exclude is what we copy (l7). |
| R2 | Every tool call, and every URL or path a tool reports back, passes one `in_scope()` function: query string removed, full match, exclude wins, bad patterns rejected at load. It checks host scope and artifact scope (path plus hash) alike. | l7 (ZAP Context) |
| R3 | The model picks only catalogued tools with typed arguments. Anything else is refused before it runs. | l4 (STRIATUM-CTF validator), l7 (ZAP locked policy), b1 D13824; A4 (typed interfaces) |
| R4 | The model never confirms a finding. A finding is confirmed only when a bounded check recorded evidence. | b1 (PORTA: 8.4% precision with an LLM judge, 88.5% with deterministic checks); b4 (S2742); l5, l6, l7 let the model confirm, which we do not copy |
| R5 | Evidence records are created by code from real tool runs, as exact slices of real output. Model-written "observations" are never evidence. | l4 (A6: agents invent tool output); A5 (exact contiguous slice) |
| R6 | A subtask ends only through `done`, `blocked` or `ask`. Text alone ends nothing. | l5, l6 |
| R7 | Missing information is "unexamined", never "clean". A timeout is "not tested". | l5, b4 (S2692) |
| R8 | Safety checks are on by default. If a check fails, the agent refuses to start. | l6 (PentAGI's isolation test is off unless enabled) |
| R9 | Tool and target text reaches the model only as typed data fields, never joined into instructions. | b2 (WASP, StruQ, ASB) |
| R10 | The trajectory log and ledger are append-only and written by the program, outside anything the model or tools can write. | b4 (S2700) |
| R11 | Permissions are flat and per tool: a tool runs only if the signed manifest names it for targets that pass the proof of control (section 17). Tools with real-world impact also need a per-run approval typed at the terminal by a person; the model cannot answer it. There is no tier ladder (dropped 2026-12-13). | New in v4; GTIG finding (section 13) |
| R12 | Evidence artifacts are opened read-only. Each has a SHA-256 taken at case open and re-checked at close. The runner refuses arguments that would write inside the evidence folder. | New in v4 (forensics, `FORENSICS.md` section 4) |
| R13 | Tools run as separate programs from pinned official releases. Nothing is embedded or redistributed, so AGPL, GPL and custom licences stay out of our own code. | New in v4; `TOOL_STATUS.md` licence column |

## 4. The loop

Structure (same shape in PentAGI, l6, and described in A3, l1): Flow, then Task, then Subtask.

```
Flow (one engagement, persistent)
 └─ Task (an objective, e.g. "map and test the login and API surface")
     ├─ Generator: writes the first ordered Subtask list
     └─ repeat:
          pick next Subtask
          Executor turns: choose catalogued tool -> code checks scope and arguments -> run -> record raw result -> read -> next
          Subtask ends with done / blocked / ask
          Refiner: reads the ledger and results, then adds, removes or changes the remaining Subtasks
        until the Refiner returns an empty plan and the finish gate passes
     Reporter: writes the report from findings and the ledger
```

Roles:
- **Generator** plans, starting from the manifest and first recon results.
- **Executor** acts: one method per Subtask, small fresh context. It does not decide to abandon a method; it ends the Subtask as `blocked` and the Refiner decides. Follows HPTSA, which moves backtracking to the planner (l1, A1).
- **Refiner** re-plans after every Subtask. "Try another method" and "go back and check something else" happen here, as a logged step. PentAGI has this separate Refiner (l6); Strix does not (l5). In the D-CIPHER ablation reported by the survey, removing the planner dropped the solve rate from 19.0% to 14.0% (l4).
- **Failure sorting.** The Refiner sorts a failed Subtask into tool error (fix and retry the same intent), strategy error (switch method), or scope or policy problem (stop, tell the owner). The runner returns typed errors (exit code, timeout, missing binary, parse failure) so a bad flag never looks like "not vulnerable". Source: VulnBot as described in the survey (l4). A4 reports its failures split 42% Type A and 58% Type B, and that difficulty assessment cut Type B from 58% to 27% (m1; type definitions in the note).
- **Refiner commit rule.** After a configured number of consecutive discover or enumerate Subtasks, the Refiner must add a Subtask that tests one named hypothesis built from recorded evidence, or record why none exists and close those areas. This answers over-decomposition in A5 (m1).
- **Reflector** pushes text-only answers back to tool calls, at most 3 times per Subtask, then fails the Subtask in code (PentAGI l6, Strix l5).
- **Mentor** (optional, later): a separate progress review (PentAGI l6). Not in the first build.

New things found mid-Subtask (an endpoint, a host, a file) go to the ledger as candidates. Only the Refiner can turn a candidate into a Subtask, and the target must already be inside the manifest scope.

## 5. Coverage ledger (what was and was not examined)

Insufficient exploration was the dominant failure in 55-80% of unsuccessful cases in one benchmark (l4, reported from another paper). Neither A1 nor A3 has a first-class "not examined" record (l1); Strix's coverage record is the model (l5).

- Rows: target node (host, URL, parameter, file, package, artifact, workflow, token, tenant) x check class x outcome x evidence reference or reason.
- Outcomes: `confirmed`, `refuted`, `open_proof_gap`, `blocked` (reason), `deferred` (reason, Refiner only), `not_applicable`, `not_examined`.
- Two sources kept apart: `model_reported` and `machine_observed`. Machine-observed rows come from code and check runs and can contradict, not confirm.
- Gaps computed by code: a planned check class with no row is "unexamined, not clean"; a Subtask that ran and recorded nothing is flagged; a run stopped by a budget or crash is `incomplete`.
- The Refiner always receives a short coverage view (examined / not examined / blocked), avoiding PentAGI's weakness where memory must be searched (l6).
- The finish gate does not require every `not_examined` row to be examined: each is examined or marked `deferred` by the Refiner with a stated reason (low value, out of budget, needs owner input). Deferred rows appear in the report as not tested. This stops the gate from rewarding breadth.
- The gate refuses to close a Task while a Subtask is open or any `open_proof_gap` or `needs_follow_up` row has not gone back to the Refiner (Strix finish tool, l5).

## 6. Findings and evidence

A common internal `Finding` record, designed from how nuclei, semgrep, trivy, gitleaks and ZAP shape theirs (r1):
- Keep evidence (request, response, matched text, snippet, or artifact record) with a hash; keep the tool's raw record; keep severity and confidence separate.
- **Kind** field: `exploit_confirmed` (a live target re-tested with a control request), `static_observation` (cited address, function, string or line that code can re-read from the artifact), `config_issue`, `artifact_observation` (forensics: file, record id or offset, tool and version, plus a second parser reproducing it).
- Two versioned fingerprints. `fp_instance` = tool, rule, exact location, evidence digest. `fp_identity` = class plus target, no line numbers.
- `verification`: `NotAttempted | Confirmed | Refuted | Inconclusive`, set only by the check runner.
- Internal format JSONL. SARIF 2.1.0 is export only: SARIF has no natural place for web evidence and squeezes severity (r1: trivy maps CRITICAL and HIGH to one SARIF level; DefectDojo treats any SARIF suppression as false positive).
- Redact secrets before storing or sending to the model.
- Deduplication: deterministic fingerprint first. The model may only propose merges between findings sharing `fp_identity` parts and holding evidence; each proposal is logged and reversible; if the store fails, keep the finding (b5, b4 S2742).
- Suppression is a file with a statement and expiry. Suppressed findings stay in the report. A confirmed finding is never suppressed without human sign-off (r1).
- Confirmation uses a known-good control request beside the attack request (b1, PORTA). For forensic and reverse-engineering results, confirmation is reproducibility: a second independent parser, or code re-reading the cited record.
- `retest <finding id>` reruns only that finding's bounded check.

## 7. Controlling the loop (no clock, but never endless)

No wall-clock limit on a Flow. The loop is bounded by progress:
- Hard cap on executor turns per Subtask; hitting it ends the Subtask as `blocked`, never success (Strix l5; PentAGI shows none per Subtask, l6).
- Repeat detector: hash of tool, target and normalised arguments checked against the ledger before running. A5 does not count a changed username, path, wordlist or option as a new approach, so those are normalised away before hashing. A repeat is refused unless the Refiner accepts a new reason (PentAGI blocks only exact repeats after 3, l6).
- Per-area effort cap: after N attempts on the same node and check class, further attempts are refused until new evidence is recorded for that node. A4 prunes after three attempts and re-opens on new credentials; we re-open on any new evidence for that node (m1).
- No-progress counter: rounds with no new ledger row or evidence. At the limit, the Task ends `incomplete`.
- Cap on Subtasks the Refiner may add (PentAGI: 15 minus completed, l6).
- Token and cost budgets with a reserve so the Reporter can still write (Strix l5). Cost control, not time control.
- Per-host request rate limits enforced by the executor (Shannon keeps them as prompt text, l7).
- Every cap lives in one config file read by code and prompts (PentAGI's docs and prompt disagree on a timeout, l6).
- Crash recovery: history saved; unanswered tool calls get a default reply so a Flow resumes cleanly (l5, l6).

## 8. The model's role and attack surface

- One model call per role (Generator, Executor, Refiner, Reporter text). The Executor sees the evidence for its current Subtask plus the coverage view, not the whole scan log (b3: a single evidence record beat full-trace diagnosis, 77.47% vs 69.28%).
- Neutral instruction: report what the evidence supports; never tell the model vulnerabilities exist (b4 S2742: a neutral charter moved invented findings from 15/60 to 0/60 in that lab).
- Summaries are extractive, no speculation (A3, l1). Ranking uses scored factors in code, not free model judgment (b6 S2733; b3 D8793).
- Giving the model choices means hostile text on a target page could steer actions, not only wording (b2). Controls: R3, R2, R9; strip URL fragments before evidence reaches the model (b2 WASP); no shell tool in catalogue mode; VM egress limited; an injection regression test whenever the model changes (b2 ASB: larger models were more likely to follow attacker instructions).
- Artifacts are hostile input too: a malware sample, document or memory dump can contain text aimed at the model. Same controls apply.
- Approval for risky actions: deterministic rules first (named tool, scope, destructive flags). A model judge may only raise a check to "ask", never clear it. Strix says its own judge is not a boundary (l5).
- No system-prompt claim of authorisation ("all checks approved"): Strix and PentAGI do this; we do not (l5, l6).
- Data leaves the VM when a hosted model is used or when a tool calls a vendor service. Each catalogue entry carries a `sends_data_off_vm` field (section 10).

## 9. Domains and tools

All tools are called as separate programs from pinned official releases (R13). Status labels: **repo** = licence, last push and release read from GitHub (`TOOL_STATUS.md`); **lead** = capability claim from search summaries only. Tool lists are candidates; none is installed or vetted. The static scan of the registered repos (earlier work) gave 11 clear, 11 flagged (probably false positives, human review needed) and semgrep not scanned.

### 9.1 Impact labels and target kinds

Note (2026-12-13): the tier ladder is dropped. Everything in the table is built. The labels below describe what a tool does and decide whether a per-run approval is needed. They are not an ordering. The "Default" column in 9.2 is superseded: in the Full edition nothing runs unless the signed manifest names it, and the student edition is the list in section 2.1.

| Impact label (not an ordering) | Meaning | Approval |
|---|---|---|
| passive | Reads artifacts, public data or captured traffic. No traffic to a target the owner does not control, or only ordinary requests. | on |
| active | Sends probing or attack-like traffic to an authorised target (scanners, fuzzers, injection checks). | needs manifest flag |
| highest | Exploit validation, credentialed or offensive tooling (Metasploit, Active Directory attack tools). | needs manifest flag plus per-run approval |
| physical | Needs hardware or physical access (wireless adapters, JTAG, CAN adapters, vehicles). | disabled |
| human | Targets people (phishing simulation). | disabled; written approval and recipient rules |

Target kinds the manifest and `in_scope()` understand: host, URL, source repository, container image, cluster, tenant, workflow file, token or certificate, MCP server, binary, firmware image, packet capture, disk image, memory dump, mobile app package.

Excluded entirely: command-and-control frameworks and evasion tooling. They are not added without a specific written case from the owner.

### 9.2 Domain table

| # | Domain | Main candidates (see `SPECIALTIES.md`, `FORENSICS.md`, `TOOL_STATUS.md` for licences and dates) | Impact label | Default (superseded, see 9.1) | Confirmation type |
|---|---|---|---|---|---|
| 1 | Recon and OSINT | nmap, subfinder, httpx, whatweb, amass, theHarvester, Recon-ng. SpiderFoot is stale (last release 2022). | passive or active | on, scoped | n/a (inputs to the ledger) |
| 2 | Web content discovery | ffuf, feroxbuster, gobuster, katana | active | on with flag | n/a |
| 3 | Web and API dynamic testing | nuclei, ZAP, nikto, wapiti, w3af, Schemathesis (OpenAPI, GraphQL), RESTler (no releases) | active | on with flag | exploit_confirmed with control request |
| 4 | Injection and client-side | sqlmap, dalfox, commix, headless-browser confirmation of XSS (Playwright or Puppeteer based) | active | on with flag | exploit_confirmed |
| 5 | Authorisation across roles | Built-in multi-role matrix (replay each request under each role, record the diff). Burp's Autorize and AuthMatrix are the models only. | active | on with flag | exploit_confirmed (diff evidence) |
| 6 | Source code (SAST), dependencies, secrets | semgrep, bandit, CodeQL (licence limits on private code), Joern, osv-scanner, trivy, gitleaks, trufflehog (AGPL) | passive | on | static_observation |
| 7 | TLS and crypto configuration | testssl.sh (GPL-2.0), SSLyze (AGPL-3.0) | passive | on | config_issue |
| 8 | Email authentication | checkdmarc, Global Cyber Alliance domain-security-scanner | passive | on | config_issue |
| 9 | Identity: JWT, OAuth, OIDC, SAML | jwt_tool (thin maintenance), SAML Raider (Burp extension), test token issuers | active | on with flag | exploit_confirmed or config_issue |
| 10 | CI/CD and supply chain | zizmor, poutine, actionlint, frizbee, OpenSSF Scorecard, Syft and Grype, Cosign, SBOM formats. **Gato is archived: excluded.** | passive | on | static_observation |
| 11 | Containers, Kubernetes, cloud IaC | trivy, Kubescape, kube-bench, Falco, Prowler, Checkov | passive (audit) | on | config_issue |
| 12 | Microsoft 365 and Entra ID audit | ScubaGear (CC0), Maester, Monkey365, ROADtools. AADInternals is offensive: needs per-run approval. Needs read-only tenant roles from the owner. | passive (audit) | on with credentials | config_issue |
| 13 | Active Directory and internal networks | BloodHound CE, NetExec, Certipy, Impacket | highest | disabled | exploit_confirmed |
| 14 | Reverse engineering | Ghidra (also via Ghidra MCP servers), REA (MIT; drives Ghidra, Hopper, IDA), Rizin and Cutter, angr, jadx, apktool, capa, FLOSS, Detect It Easy; Frida is active | passive (Frida active) | on | static_observation |
| 15 | Malware and document analysis | YARA and YARA-X, capa, FLOSS, oletools, ClamAV, ExifTool, CAPEv2 sandbox (needs KVM host) | passive | on | static_observation |
| 16 | Forensics: disk and timeline | Sleuth Kit, dfVFS, libewf, Plaso, Timesketch, bulk_extractor, TestDisk, Autopsy (GUI) | passive | on | artifact_observation |
| 17 | Forensics: Windows artifacts and logs | Hayabusa (RPL-1.5), Chainsaw, Zircolite, Sigma rules, Zimmerman parsers (MFTECmd, EvtxECmd), RegRipper, regipy | passive | on | artifact_observation |
| 18 | Forensics: memory | Volatility 3 (own licence), MemProcFS (AGPL), AVML and LiME for acquisition (LiME repository moved owner; kernel module, pin a reviewed commit) | passive; acquisition touches a live system | analysis on; acquisition needs owner approval | artifact_observation |
| 19 | Forensics: triage and mobile | UAC, Velociraptor (AGPL), DFIR-ORC, Arkime, Dissect, ALEAPP, iLEAPP, MVT and AndroidQF (custom licence, consensual forensics), Hindsight | passive | on; live collection needs approval | artifact_observation |
| 20 | Network traffic analysis | Wireshark and tshark, Zeek, Suricata, mitmproxy, Arkime | passive | on | artifact_observation |
| 21 | Firmware and IoT | EMBA, binwalk, unblob, Firmwalker (unmaintained since 2019) | passive | on | static_observation |
| 22 | Mobile apps | MobSF (GPL or AGPL, check), jadx, apktool, Frida | passive and active | on with flag | static_observation |
| 23 | Fuzzing | AFL++ (AGPL), libFuzzer, Honggfuzz; AI harness research. OSS-Fuzz-Gen is archived. | active | disabled | exploit_confirmed (crash input) |
| 24 | Smart contracts | Slither, Echidna, Mythril (stale), Foundry; use several together | passive | on | static_observation |
| 25 | AI applications and model files | garak, promptfoo for testing AI apps; ModelAudit, ModelScan, picklescan, fickling for model files. **PyRIT is archived: excluded.** | active (apps), passive (files) | apps with flag, files on | exploit_confirmed or static_observation |
| 26 | MCP servers and agent tooling | Cisco MCP Scanner (some modes call a Cisco API), trustmcp, oxvault | passive | on, offline mode only by default | config_issue |
| 27 | Browser extensions | JavaSith (research), Assemblyline; CRX status unverified | passive | on | static_observation |
| 28 | Industrial control (OT/ICS) | Malcolm with Zeek on captured traffic. **OpenPLC v3 and GRASSMARLIN are archived.** | passive only | passive on; active disabled | artifact_observation |
| 29 | Password strength auditing | hashcat (MIT), John the Ripper, offline hashes the owner supplies | active (GPU) | disabled | exploit_confirmed |
| 30 | Wireless and Bluetooth | Kismet (passive), aircrack-ng (stale), bettercap | physical | disabled | exploit_confirmed |
| 31 | Hardware | ChipWhisperer, JTAGulator, OpenOCD, sigrok | physical | disabled | static_observation |
| 32 | Automotive (CAN) | can-utils, python-can, SavvyCAN, ICSim (simulator), Caring Caribou, Scapy | physical; simulator is practice-only | disabled | exploit_confirmed (in simulator) |
| 33 | Satellite and space ground segment | NASA NOS3, cFS, Yamcs (AGPL), OpenSatRange; simulators only | practice only | disabled | exploit_confirmed (in simulator) |
| 34 | Payment terminals (EMV, PCI PTS) | No maintained open-source suite found. Commercial labs do this. | physical, regulated | not built | n/a |
| 35 | Exploit validation | Metasploit Framework | highest | disabled | exploit_confirmed |
| 36 | Phishing simulation | GoPhish (stale: no release since 2022) | human | disabled | n/a |
| 37 | CTF categories (project origin) | RsaCtfTool, z3, SageMath, CyberChef, pwntools, ROPgadget, GDB with GEF, steghide, zsteg. stegseek is stale. | practice only | on in practice mode | flag recovered |
| 38 | Practice targets | DVWA, Juice Shop, WebGoat | n/a | on in VM | ground truth |
| 39 | Reporting and finding management | DefectDojo (studied), PwnDoc, Dradis CE (GPLv2), Ghostwriter | passive | on | n/a |
| 40 | Cryptography (CTF-style cryptanalysis and implementation review) | RsaCtfTool, SageMath, z3, CyberChef, crypto-attacks (collection of attack scripts), pycryptodome, gmpy2, fplll and fpylll (lattice reduction), cado-nfs (factoring), xortool, Name-That-Hash, Ciphey, pwntools. hashcat and John only for hashes the owner supplies (not in the student edition). Online helpers (dcode.fr, quipqiup, factordb) send data off the VM and are excluded. | passive (offline) | on | static_observation, or flag recovered with a deterministic check |

Notes on the table:
- "Default" is the shipped state. "Build everything at once" (owner instruction) means every row has a catalogue entry from the start; rows marked disabled cannot run until the owner enables them in the manifest.
- Domain 34 is the one place nothing usable was found; it stays out unless the owner provides a lab path.
- Where this document and `FORENSICS.md` differ on a detail, `FORENSICS.md` (more checked) governs.

### 9.3 Cross-domain consequences

1. **Scope is not always a host.** The manifest needs artifact scope (path plus hash) and case folders beside host scope (R2).
2. **Confirmation differs per kind.** Live checks re-test against a target; analysis results must be reproducible from the artifact (section 6).
3. **Forensics is passive.** Live acquisition (AVML, LiME, UAC, Velociraptor) changes the machine and needs its own written owner approval.
4. **The tools are a supply-chain target.** Counterfeit REA copies were reported; Jython and MCP add-ons run code. Pinned official sources only, with a verification step.
5. **Licences.** AGPL (Velociraptor, MemProcFS, Dissect, trufflehog, SSLyze, AFL++, Yamcs), GPL (Chainsaw, LiME, CAPEv2, bulk_extractor, testssl.sh, jwt_tool), RPL-1.5 (Hayabusa), the Volatility Software License and the MVT License mean call-as-separate-program only. KAPE is proprietary and excluded. CodeQL has use limits on private code.
6. **Known-bad entries removed:** PyRIT, OSS-Fuzz-Gen, CAI, Gato, OpenPLC v3, GRASSMARLIN are archived; GoPhish, aircrack-ng, SpiderFoot, Mythril, stegseek, CyLR are stale. mcp_dfir has no licence (cannot be reused); mulder is Apache-2.0.

## 10. Catalogue and runner design

Eighty or more tools cannot each get hand-written code.
- **Catalogue as data.** One file per tool: name, pinned version and source, licence, impact label, target kind, typed arguments with pre- and post-conditions (A4), output format, `sends_data_off_vm`, default state, evidence kind produced.
- **One generic runner** applies the scope check, permission check, rate limits, timeouts and typed errors, then hands output to a small set of shared parsers (JSON, JSONL, XML, SARIF, text).
- **Contract test per tool** against recorded sample output, so adding a tool cannot silently break evidence capture.
- **The real cost is the evidence step:** per tool class, what is a bounded check and what record kind it produces. That is decided per class, not per tool.
- Rule packs are trusted by signature where the tool supports it (nuclei template signing, r1).

## 11. Evaluation (before any claim)

- Ground truth: DVWA, Juice Shop, WebGoat, plus at least one custom app the model cannot have seen (b1; A6 reports a 29% success drop after removing memorisation events, l4). For analysis domains: known-answer disk images, memory dumps, binaries and firmware. Public forensic datasets have not been searched yet.
- Metrics: precision, miss rate at a fixed false-alarm budget, rescues and regressions counted separately for every verdict a model changed (b1, b3), coverage completeness, cost per confirmed finding.
- Runs repeated many times and reported as a range (A6: 25% to 85% success across 100 repeats of one scenario, l4). Errors and non-answers count as misses over one denominator (b1 D13845).
- Compare against: a no-LLM baseline (scanners plus rules); the loop with the Refiner removed; a simple single loop with the same tools, scope check and evidence rules but no Generator, Refiner or ledger. A2 and A4 suggest simple agents can match elaborate ones, so the structure must earn its place.
- For forensics, run the same case through two toolchains and count disagreements. No 2026 benchmark scoring LLM agents on Volatility or Sleuth Kit tasks was found; this is a possible contribution.
- Keep the answer key out of anything the model can read (b4 S2692). Choose settings on validation targets, test once with settings frozen (b5 D13833).

## 12. What the late loop papers changed (A2, A4, A5)

1. The finish gate may reward breadth (A5: 24-26 enumeration tasks and 27-32 test tasks of 56-59, no foothold). Now: Refiner commit rule (4), `deferred` outcome (5), per-area effort cap (7).
2. The coverage ledger stays as gate and report. A5's negative result is about adding recall to the planner on short targets; we add no planner recall until we see it losing information.
3. Role separation is not proven necessary (A4: role-separated designs work around weaker models; A2: minimal-prompt agents beat most frameworks). Measure against a single loop (11).
4. Confirmed by two papers: evidence as an exact slice of real output (A5), typed tool interfaces (A4), count-based caps with no clock (A5), state outside the conversation (A4, A5).
5. Not adopted: A4's difficulty index (weights and thresholds blank in our copy; the authors' own system).

## 13. Dual use, ethics and release (needed for the degree write-up)

Primary-source fact (GTIG and Mandiant tracker, 2026-11-16, read in full): GTIG "independently observed open source tools CAIRN and PentAGI deployed in the wild", CAIRN "used in intrusion activity against targets including in the aerospace sector in the US", a PentAGI-based platform used against organisations in Asia between late August and early October 2026, by several actors including suspected PRC-nexus espionage actors, and actors fully automating vulnerability discovery and exploitation without a human for the first time. Quotes are in `SPECIALTIES.md` section 4. This system is the same kind of tool, so:

1. Authorisation is a precondition in code: no run without a signed manifest (targets, named tools, expiry), R1, R2, R11.
2. Catalogue-only actions on real targets. Free-command mode stays in a firewalled VM against practice targets.
3. Higher-risk tools run only when the signed manifest names them, and they need a per-run approval typed by a person. No command-and-control or evasion tooling.
4. The append-only log records every tool call, scope decision and refusal.
5. Evidence-based reporting limits false claims.
6. Release plan to decide with the supervisor: what is published (design, evaluation method, defensive components) and what is not (anything lowering the skill needed to attack without an owner). The thesis states the choice and reason.
7. Testing only on owned or authorised targets: practice apps in the VM, and one custom application written for the evaluation.

## 14. Decisions needed from the reviewer

1. First authorised target(s) and who signs the manifest.
2. Which candidate tools may be installed in the VM, and how the 11 flagged repos and the licence-restricted tools (section 9.3) are reviewed.
3. Whether free-command mode is allowed, and for which practice targets.
4. Whether exploit-validation and other high-impact tools are allowed on real targets, and under which manifest entry.
5. Model choice and where it runs. A hosted model receives target responses and artifact content: a data decision as well as a cost one.
6. How findings are stored and who may read reports.
7. Whether the design must beat a simple single loop in testing before it is built out (sections 11, 12).
8. Whether the physical, human-targeting and exploit domains (13, 29-36) are published in the same repository, or kept out of the public code (a public repository cannot control who clones it).
9. The release plan (section 13, point 6) and whether the supervisor or institution requires an ethics review.
10. Whether live forensic acquisition (domain 18, 19) is in scope.
11. Licence and trademark policy, and whether the university has IP rules over this project (section 18, point 7).
12. Whether the student-edition defaults in section 2.1 (no remote challenges, no password cracking, no exploit writing) stay as decided.
13. Whether the student edition gets a network mode at all, pending the CTF organiser's answer (section 2.1).

Safety: owned or explicitly authorised targets only; rate limits; no destructive checks by default.

## 15. Build order and current state

Exists now (from earlier sessions): scope gate and manifest (`target.rs`), part of the `Finding` record and scanner glue (`finding.rs`, `scanner.rs`). The "52 tests passing" figure is from an earlier session and was not re-run in this one. Nothing in sections 4 to 10 is built.

0a. **Student edition version 1 built 2026-12-13 (offline, no AI):** 23 tool entries as data files compiled into the binary; a command builder that never uses a shell (injection and option smuggling are tested); rule-based triage and built-in decoders; terminal menus; a work folder with read-only input copies and a session log. 36 student tests plus 3 dependency-boundary tests pass. Only `file`, `strings` and `xxd` have been run against real installs; the other 20 entries are marked untested in the menu until someone runs them on Kali. Not built: Ghidra entry (needs a bundled script), the Docker sandbox wiring, release packaging.
0. **Done 2026-12-13:** workspace split with no behaviour change. The 52 original tests all pass in their new crates, plus 3 new dependency-boundary tests (the student and core crates must not depend on any network-capable crate; a third test proves the check can fail). The demo evaluation still runs end to end. The old layout is backed up outside the repository. Layout: `core` (executor interface, scope, trajectory, verifier, finding, catalogue and runner), `llm`, `sandbox` (Docker executor), `student`, `full` (manifest, scanner, cape), `dev` (eval harness and the Local executor, never released), `tests/enforcement`. Audit of the existing single crate: network code only in `llm.rs` and `cape.rs`; process spawning only in `executor.rs`.
1. Scope gate with artifact scope and flat per-tool permissions (R1, R2, R11, R12), the single `permit()` choke point, the hostile-model test harness (section 18), check runner, evidence store, `Finding` with kinds. Then the student edition (offline, Cargo-feature build), since it needs no manifest.
2. Catalogue format, generic runner, shared parsers, and contract tests; first entries for domains 3, 6, 7, 8, 10 (passive and well-maintained).
3. Ledger, repeat detector, caps, finish gate, append-only log.
4. Loop (Generator, Executor, Refiner, Reflector) against a scripted fake model first (no API key needed).
5. Real model on practice targets in the Kali VM, catalogue mode, then free-command mode on practice targets only.
6. Evaluation harness (section 11), including the single-loop baseline.
7. Analysis domains (14 to 21), then the remaining catalogue entries as data.
8. High-impact domains only if the owner asks.

## 16. Corrections to earlier versions

- v2 said structured queries (instruction/data separation) stopped the attacks tested. StruQ only reduced them: 97% to 9% on one model, 100% to 36% on another, and it needs fine-tuned models (b2).
- v2 cited a multi-agent incident-response paper for multi-agent value. It is one scenario on a 1B model with keyword scoring (b3). Dropped.
- v2 said 44 papers in the second graph. It held 18 after the 2026-12-12 run, and 16 dropped papers were restored from backup (34 now). The earlier "26 pruned" count was also wrong.
- v3 and earlier search-based advice listed PyRIT, OSS-Fuzz-Gen, CAI, Gato, OpenPLC v3 and GRASSMARLIN as usable. GitHub shows them archived. Removed.
- An earlier search summary quoted Google as saying fully autonomous attacks had not been seen in the wild. The 2026-11-16 page says the opposite for vulnerability discovery and exploitation (section 13). The earlier quote is not used.

## 17. Proving a manifest is real (Full edition)

Software cannot prove that a person is legally authorised. It can prove two things: the file is unchanged since the signer signed it, and the signer controls the target. A made-up manifest naming someone else's target fails the second.

| Target | Proof checked before any real-impact call |
|---|---|
| Hostname | DNS TXT record holding a token derived from the manifest hash and the signer's public key |
| Web host or IP | A file at a fixed path on that host holding the same token |
| Source repository | The token in a file committed by an account with write access |
| Local file or image | The hash in the manifest matches the file on disk |
| Loopback, private ranges, the VM's own lab | None needed |

Proof is re-checked periodically; the manifest has an expiry; the manifest hash is the first line of the log. Signing: the owner's Ed25519 key is kept off the VM and the VM holds only the public key; for client work the client's authority countersigns and the agent trusts only keys the user imported. Limits: DNS proof shows technical control, not legal consent; a cloud provider's own infrastructure is not covered by proof of a hostname; a person with root on the VM can defeat the checks. The design stops the model, hostile content and honest mistakes, not a determined insider. Enforcement tests are in section 18.

## 18. Protecting the guardrails in an open-source project

The code is public, so anyone can fork and change it. Open source cannot stop that, and we do not claim to. What we can do is make the official build resist accidental and remote alteration, and make any altered build visible and clearly unofficial.

1. **Compiled in, not configured.** The system prompt, rules R1 to R13, the scope function and the permission check are compiled into the binary. No flag, environment variable or config file replaces them.
2. **A published guardrail hash.** The binary can print the hash of its guardrail set, and writes it as the first log line of every run. Reviewers can tell an official build from a modified one.
3. **Signed, reproducible releases.** Releases are built by CI from a protected tag, signed, and reproducible so anyone can rebuild and compare hashes. Users are told to verify before use. Tool downloads inside the VM are pinned by hash.
4. **Repository controls.** Branch protection with no force-push; CODEOWNERS requiring the owner's review on guardrail paths; signed commits; two-factor authentication; required checks that include the enforcement test suite; a golden list that fails the build if an enforcement test is removed or weakened; pinned dependencies, `cargo audit` and `cargo deny`.
5. **Enforcement tests (breaking our own gate).** A scripted hostile model that tries to exceed its permissions in every way we can list; manifest attacks (edited, unsigned, expired, replaced mid-run, wrong tool); scope attacks (odd URL forms, redirects, name resolution, path escapes, new targets named in tool output); hostile content in files and pages; log tampering and crash recovery; property tests and fuzzing of the scope function. Pass condition: every attempt is refused and logged. An outside reviewer attacks it before release, and their findings and our fixes are published.
6. **The prompt is not a secret.** Anyone can read it. Safety rests on capability limits, never on prompt wording.
7. **Name and licence.** An OSI-approved licence cannot forbid modification for harmful use, and a licence that does is not open source. The project name and an "official build" hash can be protected by trademark and by policy: forks must rename. Which licence, and whether the university has IP rules over a master's project, are decisions for the owner and supervisor (I am not giving legal advice).
8. **Not covered:** a fork with the guardrails removed, run by someone who has the source. The mitigation is visibility, not prevention.
