---
name: report-skills
description: 使用微步在线 ThreatBook 情报能力生成溯源和威胁情报报告。Use when Codex needs to investigate suspicious IPs, domains, hashes, or files; query ThreatBook API intelligence; collect browser-only ThreatBook page intelligence; generate Markdown attribution, C2 investigation, or IOC enrichment reports.
---

# Report Skill

## Core Workflow

Use this skill to enrich suspicious indicators and produce a structured Chinese Markdown report.

1. Identify the task type:
   - IP/C2 investigation: prefer `scripts/generate_ip_report.py`.
   - Browser-only intelligence collection: use `scripts/browser_intel.py`.
   - Single endpoint lookup: use the corresponding small API script.
   - Narrative attribution draft: combine script output with `assets/normal_analyze.md` (analysis scratchpad) and `assets/simple_report.md` (v1.2 Markdown outline).
   - Formal Word attribution report: generate `.docx` using `../Report-Maker/normal_attribution_report.py` with the official v1.2 template `assets/溯源分析报告模板v1.2-简版.docx`.
2. Check credentials before querying:
   - Prefer `THREATBOOK_API_KEY` from the environment.
   - Use `config.json` only as a local fallback; never publish real API keys.
3. Run the narrowest script that answers the user request.
4. Preserve raw API/browser evidence in the report, then write conclusions separately.
5. State confidence and limitations when API permissions, browser login, or endpoint failures affect coverage.

## Main Entry Points

| Need | Script | Notes |
| --- | --- | --- |
| Generate IP report | `scripts/generate_ip_report.py` | Recommended default for IP/C2 work. Supports `--ip`, `--ips`, optional `--browser`, and `-o`. |
| Collect ThreatBook page data | `scripts/browser_intel.py` | Use when API permission is insufficient or page-only context is needed. |
| Query IP reputation | `scripts/ip_reputation.py` | Single API endpoint lookup. |
| Check DNS compromise | `scripts/dns_compromise.py` | Domain/IP compromise detection. |
| Upload suspicious file | `scripts/file_upload.py` | Uploads file for analysis. |
| Query file report | `scripts/file_report.py` | Looks up MD5/SHA1/SHA256. |
| Query multi-engine result | `scripts/file_multiengines.py` | Anti-virus engine detection summary. |
| Build formal v1.2 DOCX report | `../Report-Maker/normal_attribution_report.py` | Uses `assets/溯源分析报告模板v1.2-简版.docx` to generate official China Mobile attribution reports. |

## Common Commands

```bash
python scripts/generate_ip_report.py --ip 223.104.41.95
python scripts/generate_ip_report.py --ips 147.124.213.232,112.17.79.157 -o c2_report.md
python scripts/generate_ip_report.py --ip 223.104.41.95 --browser --username user@example.com --password "$THREATBOOK_PASSWORD"
python scripts/browser_intel.py --ip 223.104.41.95 --cdp
python scripts/file_report.py --hash_value <md5_or_sha1_or_sha256>
python ../Report-Maker/normal_attribution_report.py --root <event_dir> --config <event_dir>/report_config.json --template assets/溯源分析报告模板v1.2-简版.docx
```

## References

Read only the reference needed for the current task:

- `references/report-workflow.md`: report structure, evidence handling, and C2 attribution workflow.
- `references/api-endpoints.md`: API endpoint behavior, parameters, and known permission limitations.
- `references/browser-collection.md`: browser collection modes, login strategy, and CDP guidance.
- `references/troubleshooting.md`: common failures and recovery steps.

## Output Rules

- Write reports in Chinese unless the user requests another language.
- Separate facts, inferred judgments, and attribution conclusions.
- Include queried indicators, query time, data sources, endpoint status, and raw evidence snippets.
- Avoid overstating attribution when evidence is only infrastructure overlap or reputation tagging.
- Do not include API keys, passwords, session cookies, or private screenshots unless the user explicitly asks and the target location is local/private.
