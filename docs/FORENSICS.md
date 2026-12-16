# Forensic analysis track: tools, status and design (checked 2026-12-12)

Labels as elsewhere: **repo** = licence, last push and latest release read from the GitHub API on 2026-12-12 (licence text read where GitHub could not classify it); **lead** = capability claim seen only in a search-result summary, not in the project's own documentation. Nothing here is installed or vetted. Full numbers for these repositories are in `docs/TOOL_STATUS.md`.

## 1. What was already planned, and whether it holds up

The plan (`ARCHITECTURE.md` section 9) listed volatility3, plaso, sleuthkit, yara, sigma and ghidra. All six exist and are maintained.

| Tool | Licence | Latest release | Status |
| --- | --- | --- | --- |
| Volatility 3 | Volatility Software License 1.0 (not OSI-approved; read before any redistribution) | v2.28.2, 2026-09-17 | repo |
| Plaso (log2timeline) | Apache-2.0 | 20261027 | repo |
| The Sleuth Kit | mixed, in its licence files (no single root file); read before use | 4.15.0, 2026-04-15 | repo |
| YARA / YARA-X | BSD-3-Clause both | YARA v4.6.0 (2026-10-27); YARA-X v1.25.0 (2026-11-26) | repo |
| Sigma | rules under Detection Rule License 1.1; specification public domain (text read) | r2026-07-01 | repo |
| Ghidra | Apache-2.0 | 12.2, 2026-10-22 | repo |

## 2. Tools the plan was missing

| Sub-area | Tool | Licence | Latest release | Notes | Status |
| --- | --- | --- | --- | --- | --- |
| Disk images | Autopsy (GUI over Sleuth Kit) | not read (check) | 4.23.1, 2026-05-07 | GUI, plug-ins; less suited to scripted runs | repo, lead |
| Disk images | dfVFS (virtual file system layer used by Plaso) | Apache-2.0 | 20260924 | Lets code read E01, VHD and partitions without mounting | repo |
| Disk images | libewf (E01 image format) | LGPL-3.0 | none listed | Needed to read the standard forensic image format | repo |
| Carving | bulk_extractor (GPL for post-2015 code; earlier NPS code is public domain, text read), TestDisk and PhotoRec (GPL-2.0) | see left | v2.2.0 (2026-08-18) for bulk_extractor | Recover files and strings from raw data | repo |
| Timelines | Timesketch (collaborative timeline review) | Apache-2.0 | 20261014 | Plaso output goes here for analysts | repo |
| Timelines | dfTimewolf (workflow glue) | Apache-2.0 | none listed | Chains collection, processing and Timesketch | repo |
| Windows event logs | Hayabusa (Sigma-based timelines; can scan logs inside E01 and VHDX images without mounting, per a lead) | Reciprocal Public License 1.5 (text read; copyleft terms, read before use) | v4.5.2, 2026-12-08 | | repo, lead |
| Windows event logs | Chainsaw (repository now under WithSecureOpenSource; the old WithSecureLabs path is not the current one) | GPL-3.0 | v2.18.1, 2026-11-29 | | repo |
| Windows event logs | Zircolite (Sigma-based) | LGPL-3.0 or later (text read) | v4.10.2, 2026-12-02 | | repo |
| Windows artifacts | Eric Zimmerman's tools (MFTECmd MIT, 2026.10.1; EvtxECmd lives in the `evtx` repository, MIT; KapeFiles MIT) | MIT | see left | The .NET 10 builds run on Linux per a lead, but some features such as volume shadow copies need Windows | repo, lead |
| Windows artifacts | RegRipper 3.0 (permissive licence text), regipy (MIT; reads hives offline) | see left | RegRipper none listed; regipy rust 0.1.0a3 | | repo |
| Windows artifacts | KAPE (collection and orchestration) | proprietary, free for government, education, research and internal use, not for paid work on a third party's network (Kroll's terms as reported by a lead) | n/a | Not usable if this work later becomes a service; Velociraptor or UAC cover collection | lead |
| Memory acquisition | AVML (Microsoft, MIT, userland, Rust), LiME (GPL-2.0, kernel module) | see left | AVML v0.22.0 (2026-11-30); LiME v1.12.0 (2026-03-31) | **LiME's repository moved from 504ensicsLabs to jtsylve**. Same repository (created 2014, not a fork), but I cannot verify why. It is a kernel module, so pin a reviewed commit | repo |
| Memory analysis | MemProcFS (AGPL-3.0, v5.19 on 2026-10-05) | AGPL-3.0 | v5.19 | Presents memory as a file system | repo |
| Memory acquisition on hardened systems | LEMON (eBPF-based; DFRWS EU 2026 paper) | not checked | n/a | The authors say LiME and AVML fail on hardened systems; their claim | lead |
| Triage and collection | UAC (Linux and Unix live response, Apache-2.0, v3.5.0 on 2026-12-07), Velociraptor (AGPL-3.0, v0.77.4 on 2026-11-23), DFIR-ORC (LGPL-2.1, v10.4.1), CyLR (GPL-3.0, last release 2021, stale) | see left | see left | A source says Velociraptor is Apache-2.0 and another says AGPL-3.0; the licence file says AGPL-3.0 | repo |
| Frameworks | Dissect (Fox-IT, AGPL-3.0; target 3.25.1 on 2026-02-25), ForensicArtifacts definitions (Apache-2.0), Turbinia (Apache-2.0, last release 2025-01), GRR (Apache-2.0, v4.0.0.0 on 2025-12) | see left | see left | Dissect parses many image types in Python; ForensicArtifacts is a shared list of where evidence lives | repo |
| Network | Zeek, Suricata, Wireshark and tshark (already planned), Arkime (Apache-2.0, v6.9.3 on 2026-12-10, full packet capture and search) | see left | | NetworkMiner: not checked | repo |
| Mobile | MVT (Amnesty, custom MVT License 1.1, v2026.11.30), AndroidQF (same licence, v1.8.3), ALEAPP and iLEAPP (MIT, v2026.5.0 on 2026-11-27) | see left | see left | MVT is for consensual forensics and its custom licence must be read before use. A 2026 independent assessment of MVT and AndroidQF recommended evidence-handling improvements (Amnesty report, lead) | repo, lead |
| Browser | Hindsight (Apache-2.0, v2026.11; the repository now sits under RyanDFIR) | Apache-2.0 | v2026.11 | | repo |
| Files and documents | FLOSS (Mandiant, Apache-2.0, v3.2.0), capa (Apache-2.0, v10.0.0), Detect It Easy (MIT), ClamAV (GPL-2.0, 1.5.5), ExifTool (GPL-3.0), oletools (BSD-style, last release 2024-07), Didier Stevens' suite (no licence file; do not assume terms), stegseek (GPL-2.0, last release 2021, effectively stale) | see left | see left | | repo |
| Malware sandbox | CAPEv2 (GPL-3.0, active) | GPL-3.0 | none listed | Needs KVM and a dedicated host, not a plain VM terminal | repo |

## 3. Forensic MCP servers and research on LLMs in forensics

| Item | What it is | Status |
| --- | --- | --- |
| mulder (Apache-2.0, v1.6.6 on 2026-12-09) | MCP server exposing Volatility 3, Sleuth Kit, Plaso, Hayabusa, YARA and bulk_extractor, with a per-case SQLite database. Its page claims 80+ tools | repo; capability claim is a lead |
| mcp_dfir (v0.1.2, April 2026) | MCP server running Volatility 3 and Sleuth Kit in a Docker container with read-only and read-write case folders. **The repository has no licence**, so its code cannot be reused | repo, lead |
| Fraunhofer FKIE (2025, arXiv 2506.00274) | Argues that MCP could make LLM forensic workflows more transparent, reproducible and legally defensible; theoretical | lead |
| Timeline-analysis evaluation methodology (2025, arXiv 2505.03100) | A standardised method and dataset for testing LLMs on forensic timelines, modelled on NIST tool testing; tested with ChatGPT | lead |
| Rule-based AI plus RAG for incident timelines (arXiv 2409.02572) | Narrative timeline reports from detection rules plus a retrieval-augmented agent | lead |

I found no 2026 benchmark scoring LLM agents on Volatility or Sleuth Kit tasks. That is a research gap this project could address. The three arXiv papers are not read; they are the first reading list for this track.

## 4. Design consequences for this system (my reading)

1. **Evidence is read-only and hashed.** Each evidence item is a file path plus a SHA-256 taken when the case opens. Tools receive evidence through read-only mounts or read-only access layers (dfVFS, libewf). The runner refuses any tool argument that would write inside the evidence folder, and it re-hashes at close to prove nothing changed.
2. **Scope is the case, not a host.** The manifest names evidence items and an output folder. The artifact-scope change already proposed in `SPECIALTIES.md` section 8 covers this.
3. **Everything is passive tier.** No forensic tool in this list needs the active tier. Live acquisition (AVML, LiME, UAC, Velociraptor) touches a running system and needs its own owner approval, written down, because collecting changes the machine.
4. **Confirmation means corroboration.** A forensic finding is confirmed when a second, independent parser reproduces it (for example Volatility's `pslist` against `psscan`, or Hayabusa against Chainsaw), or when code can re-read the cited record from the image. The model never confirms; it can propose a hypothesis and which parser to rerun.
5. **Finding kind:** `artifact_observation` with a citation (file, record id, offset, tool and version). This extends the finding-kind field already proposed.
6. **Normalise once.** Plaso is the timeline backbone, Sigma is the detection language, YARA is the file and memory scanner. Adapters for the other tools convert output to the finding record instead of being special cases.
7. **Version and licence per tool.** AGPL (Velociraptor, MemProcFS, Dissect), GPL (Chainsaw, LiME, CAPE, bulk_extractor), RPL-1.5 (Hayabusa), the Volatility licence and the MVT licence mean "call as a separate program, do not embed".
8. **Evaluation:** use known-answer images and memory dumps, run the same case through two toolchains, and count disagreements. Public forensic datasets and challenge images exist, but I have not searched for them yet; that is the next lookup.

## 5. Recommended first set for the forensic track

Core (passive, well maintained, permissive or separate-process licences): Sleuth Kit with libewf and dfVFS, Plaso with Timesketch, Volatility 3, YARA-X, Sigma with Zircolite or Chainsaw, Zimmerman's parsers, FLOSS and capa, ExifTool, Arkime or Zeek for captures. Add mobile (ALEAPP, iLEAPP, and MVT after reading its licence) and live collection (UAC) only after the owner approves each.

## 6. Still to check

Public forensic datasets and challenge images for evaluation; NetworkMiner; Autopsy's licence file; the three forensic-LLM papers; whether Hayabusa's RPL-1.5 allows our intended use; the reason LiME's repository moved.
