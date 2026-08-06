# Report Workflow

## IP and C2 Investigation

Use `scripts/generate_ip_report.py` as the default entry point.

Recommended sequence:

1. Query each IP through API mode first.
2. Add `--browser` when API data is incomplete, permission-limited, or the user needs page-level ThreatBook evidence.
3. For multiple IPs, use `--ips` and create a single investigation report path with `-o` when the script supports it.
4. Compare indicators across:
   - threat level and confidence
   - tags and judgments
   - related domains
   - DNS records
   - related samples
   - geolocation and ISP
   - activity/campaign names

## Report Sections

Use this structure for attribution-style reports:

1. 事件背景
2. 初始线索
3. 线索分析
4. 威胁情报分析
5. 关联基础设施
6. 攻击链或 C2 架构
7. 归因判断
8. 置信度与限制
9. IOC 列表
10. 处置建议

## Evidence Discipline

- Mark API-returned facts as facts.
- Mark cross-source correlation as analysis.
- Mark actor or campaign attribution as judgment.
- Include endpoint failures in coverage notes.
- Prefer concrete indicators and timestamps over broad claims.

## Template Asset

`assets/normal_analyze.md` is a narrative attribution template. Use it as a starting point, but replace placeholders and remove sections that are not supported by evidence.
