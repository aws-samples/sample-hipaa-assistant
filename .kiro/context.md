# hipaa-agent — working context

Internal working notes for the Kiro agent building this product. Not user-facing docs.

## What this is
An off-the-shelf, production-quality HIPAA compliance guidance system for AWS HCLS startup
customers. It shifts compliance left: it gives CFR-grounded guidance AND catches code/system
changes that would introduce a HIPAA gap before they ship. Every claim is cited to verbatim
CFR text plus expert interpretation. It never guarantees compliance (guidance, not legal advice).

## Locked decisions (2026-06-18)
1. Retrieval = deterministic, structured, citation-exact (NOT semantic/embedding for the CFR).
   Rationale: legal citation needs exact, traceable, reproducible retrieval; the regulation is
   finite and enumerable. A `Retriever` interface seam keeps a future semantic layer over the
   larger interpretation corpus (NIST/OCR/AWS) as a clean ADD, not a rewrite.
2. Agent placement = BYO-agent. The user's own assistant (Kiro/Q/Claude/Cline) is the LLM; we
   ship none. ~$0 to run, tiny deterministic surface. The assistant absorbs lexical-recall
   weakness by rephrasing NL into our exact tool calls.
3. Language = Go, single static binary (off-the-shelf, no runtime/deps; native HCL later).
4. Built FRESH and independent. Do NOT reuse hipaa-scanner.
5. Personas -> surfaces:
   - Developer  -> MCP server in their assistant (in-workflow, cited)
   - AWS SA     -> same MCP server in Kiro
   - Compliance officer -> a self-grounding, portable, cited REPORT they read; they can paste it
     into ChatGPT/Gemini to ask questions, so the report must carry verbatim CFR + citations
     INLINE (grounding lives inside the document). NOT a CLI; they don't operate tooling.
   - CLI exists only for CI/automation + headless report generation, not as the officer's UI.
6. MVP regulation scope = Security Rule, 45 CFR 164 Subpart C (164.302-318). Broaden later.

## Product principle (customer obsession: credibility is the product)
NEVER assert compliance. Output is cited guidance. Mirrors the advisory-not-pass/fail stance.
Report artifact is self-grounding so an external LLM can't drift off the cited text.

Trust rules (do not take shortcuts that sacrifice these):
- CFR text is ALWAYS fetched verbatim and live from eCFR. Never hardcode or paraphrase the
  regulation itself. Cache by immutable issue date only.
- Every answer surfaces: exact citation (45 CFR 164.xxx), the published version date, and a
  source URL the customer can click to verify independently.
- Required vs Addressable is read from the regulation text, not asserted by us.
- Interpretation (NIST 800-66r2 / OCR / AWS) is honestly attributed to its source with a
  pointer; we never fabricate quotes or present our paraphrase as the regulation.
- When we are unsure or lack grounding, we say so. No confident filler.

## Source-freshness policy (verifiable + current)
Every reference source must be reputable AND current, meaning either a continuously-updated living
page from the source of record, or the current edition of a foundational standard. Approved sources:
- eCFR (live) — the law itself, always current.
- AWS HIPAA Compliance + AWS HIPAA Eligible Services Reference — living AWS pages, verified resolving.
- NIST SP 800-66 Rev. 2 (Feb 2024) — the CURRENT revision (no r3 exists) and the implementation guide
  HHS/OCR points to; kept as the latest edition of a foundational standard.
REMOVED: "Architecting for HIPAA Security and Compliance on AWS" whitepaper — AWS has ARCHIVED it, so
it fails the freshness bar. Do not re-add archived docs.
WATCH: NIST 800-66 r3 and the Jan 2025 HIPAA Security Rule NPRM (may remove Required/Addressable). When
either finalizes, refresh sources and revisit designations.

## Credibility audit (2026-06-18, independent subagent)
Audited catalog AWS mappings + sources. Fixes applied: re-anchored off the archived AWS whitepaper onto
the living AWS HIPAA Compliance page; replaced "TLS 1.2+" (a protocol) in AWSServices with real
implementers (Elastic Load Balancing TLS policies, S3 aws:SecureTransport); softened an over-claiming
encryption guidance line; changed automatic-logoff entries from config settings to parent services.
Confirmed: all designations correct, every ePHI-bearing service is HIPAA-eligible, no compliance-
guaranteeing language. Re-run such an audit whenever the catalog grows.

## Iteration roadmap (each ships something whole)
1. Grounded core + guidance: live eCFR retrieval (verbatim, versioned, cached) + control catalog
   (std/spec -> required|addressable -> AWS mapping -> cited interpretation) + cited query API,
   exposed as an MCP server.
2. Shift-left change analysis: diff-aware eval of code/IaC changes, cited. Entry points: MCP tool
   (real-time IDE), pre-commit hook, CI/PR gate.
3. Existing-state posture + the self-grounding compliance-officer report artifact.
4. Polish + reach: optional web view, broaden reg scope where verifiable, hardened packaging.

## eCFR API (verified live 2026-06-18)
Base: https://www.ecfr.gov  (public, no auth; set a descriptive User-Agent)
- GET /api/versioner/v1/titles.json
  -> title 45 object has latest_issue_date / up_to_date_as_of (currentness date). Use it as the
     {date} for full requests so we always pull the latest published text.
- GET /api/versioner/v1/full/{date}/title-45.xml?part=164&subpart=C&section=164.312
  -> GovInfo CFR XML. <DIV8 N="164.312" TYPE="SECTION"> with <HEAD> + ordered <P> verbatim text.
     hierarchy_metadata JSON attr carries "citation":"45 CFR 164.312". Required/Addressable is
     literally in the paragraph text, e.g. "Automatic logoff (Addressable)".
  -> DIV6 = subpart, contains DIV8 sections; can fetch a whole subpart or a single section.

## Build status
- [in progress] Iteration 1: cfr package (eCFR client + XML parse), control catalog, retriever
  interface + lexical retriever, MCP server, tests, README.
