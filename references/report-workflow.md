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

## Formal Report Structure (v1.2 Template)

Formal attribution reports follow `assets/溯源分析报告模板v1.2-简版.docx` (and its Markdown outline `assets/simple_report.md`):

1. **封面**：事件名称、`溯源分析报告`、年月、部门
2. **目  录**：自动目录（涵盖 1–3 级标题）
3. **概  览**：12 项元信息表（文档名称、负责人、审核人、完成时间、事件名称、事件时间、事件类型、事件来源、先验场景、后验场景、攻击者数量、受害者数量）
4. **一、概述**：发现时间、异常现象、事件定性、扩展发现
5. **二、溯源详细过程**：总体溯源思路、总体攻击路径图，以及三阶段分析：
   - （一）第一阶段——初始线索分析（1.阶段目标 / 2.分析过程【（1）情报分析、（2）日志分析】/ 3.特征总结）
   - （二）第二阶段——第一轮扩展线索分析（同上结构）
   - （三）第三阶段——第二轮扩展线索分析（同上结构）
6. **三、溯源分析结论**：归因判断、置信度与证据限制、处置建议
7. **附件一 IOC信息** / **附件二 攻击者数量与列表** / **附件三 受害者数量与列表**（可选 **附件四 参考情报来源**）

## Evidence Discipline

- Mark API-returned facts as facts (with source and query timestamp).
- Mark cross-source correlation as analysis.
- Mark actor or campaign attribution as judgment (state confidence and limitations).
- Include endpoint failures and missing coverage notes.
- Prefer concrete indicators and timestamps over broad claims.

## Template Assets

- `assets/溯源分析报告模板v1.2-简版.docx`: official China Mobile v1.2 Word template (A4, header logo, page-number footer, Chinese official typography, TOC, and 12-row overview table). Used directly by `../Report-Maker/normal_attribution_report.py`.
- `assets/simple_report.md`: Markdown outline aligned with the v1.2 Word template.
- `assets/normal_analyze.md`: working analysis scratchpad for intermediate intelligence/log notes. Replace all placeholders and omit unsupported claims.
