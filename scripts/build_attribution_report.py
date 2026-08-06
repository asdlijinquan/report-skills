from pathlib import Path
import csv
import json

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


ROOT = Path(__file__).resolve().parent
OUT = ROOT / "2026-5月-APT-C-09（摩诃草)攻击事件溯源分析报告_完整版.docx"


def find_file(part, suffix=None):
    for path in ROOT.iterdir():
        if part in path.name and (suffix is None or path.suffix.lower() == suffix):
            return path
    raise FileNotFoundError(part)


def set_cell_shading(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120):
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for m, v in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{m}"))
        if node is None:
            node = OxmlElement(f"w:{m}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(v))
        node.set(qn("w:type"), "dxa")


def style_table(table, header_fill="F2F4F7"):
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    for r, row in enumerate(table.rows):
        for cell in row.cells:
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            set_cell_margins(cell)
            for p in cell.paragraphs:
                p.paragraph_format.space_after = Pt(0)
                for run in p.runs:
                    run.font.size = Pt(9)
                    run.font.name = "Microsoft YaHei"
                    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
            if r == 0:
                set_cell_shading(cell, header_fill)
                for p in cell.paragraphs:
                    for run in p.runs:
                        run.bold = True


def add_table(doc, headers, rows, widths=None, header_fill="F2F4F7"):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    for i, h in enumerate(headers):
        table.rows[0].cells[i].text = str(h)
    for row in rows:
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = "" if value is None else str(value)
    style_table(table, header_fill)
    if widths:
        for row in table.rows:
            for idx, width in enumerate(widths):
                row.cells[idx].width = Inches(width)
    return table


def add_caption(doc, text):
    p = doc.add_paragraph(text)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(8)
    for run in p.runs:
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(89, 89, 89)


def add_bullet(doc, text):
    p = doc.add_paragraph(text, style="List Bullet")
    p.paragraph_format.space_after = Pt(4)
    return p


def add_number(doc, text):
    p = doc.add_paragraph(text, style="List Number")
    p.paragraph_format.space_after = Pt(4)
    return p


def add_picture(doc, path, width=6.2):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    run.add_picture(str(path), width=Inches(width))


def read_path_graph():
    path = find_file("路径", ".json")
    data = json.loads(path.read_text(encoding="utf-8"))
    names = {node["id"]: node["name"] for node in data["nodes"]}
    edges = []
    for line in data["lines"]:
        edges.append((line["time"], names.get(line["source"], line["source"]), names.get(line["target"], line["target"])))
    return sorted(edges)


def read_victim_counts():
    csv_path = next(ROOT.glob("_SELECT_*.csv"))
    rows = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 2:
                rows.append((row[0], row[1]))
    return rows


def configure_doc(doc):
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(1)
    section.bottom_margin = Inches(1)
    section.left_margin = Inches(1)
    section.right_margin = Inches(1)
    section.header_distance = Inches(0.492)
    section.footer_distance = Inches(0.492)

    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.10

    for name, size, color, before, after in [
        ("Heading 1", 16, "2E74B5", 16, 8),
        ("Heading 2", 13, "2E74B5", 12, 6),
        ("Heading 3", 12, "1F4D78", 8, 4),
    ]:
        st = styles[name]
        st.font.name = "Microsoft YaHei"
        st._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        st.font.size = Pt(size)
        st.font.color.rgb = RGBColor.from_string(color)
        st.font.bold = True
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)


def build():
    doc = Document()
    configure_doc(doc)

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title.paragraph_format.space_before = Pt(120)
    run = title.add_run("2026-5月-APT-C-09（摩诃草)攻击事件\n溯源分析报告")
    run.font.name = "Microsoft YaHei"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    run.font.size = Pt(24)
    run.font.bold = True
    run.font.color.rgb = RGBColor(11, 37, 69)

    subtitle = doc.add_paragraph("网络事业部\n2026年6月")
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in subtitle.runs:
        run.font.size = Pt(13)

    doc.add_page_break()
    doc.add_heading("概览", level=1)
    add_table(
        doc,
        ["项目", "内容"],
        [
            ["文档名称", "2026-5月-APT-C-09（摩诃草)攻击事件溯源分析报告"],
            ["负责人", "李金全"],
            ["审核人", "赵浩天"],
            ["完成时间", "2026/6/5"],
            ["事件名称", "2026-5月-APT-C-09（摩诃草)攻击事件"],
            ["事件时间", "2026/5/18"],
            ["事件类型", "APT攻击"],
            ["事件来源", "外部威胁情报、平台告警、NetFlow、DNS解析与通联关系分析"],
            ["先验场景", "仿冒域名、疑似 C2 通信"],
            ["后验场景", "APT-C-09（摩诃草）相关攻击基础设施活动"],
            ["结论等级", "中高置信度归因：与 APT-C-09（摩诃草）活动特征和攻击链条一致"],
        ],
        widths=[1.55, 4.95],
    )

    doc.add_heading("一、概述", level=1)
    doc.add_paragraph(
        "2026年6月1日至6月4日，运营团队围绕 2026-5月-APT-C-09（摩诃草）攻击事件开展溯源分析。"
        "初始线索包含攻击者 IP 204.16.247.200 以及域名 yangchong.org、annchenn.com；"
        "后续通过 NetFlow、DNS 解析、三轮告警与攻击路径分析，扩展发现多个境外 C2/攻击节点、"
        "中转汇聚节点 39.170.9.163，以及若干受影响访问源。"
    )
    doc.add_paragraph(
        "公开威胁情报显示，APT-C-09（摩诃草）又被称为 HangOver、VICEROY TIGER、The Dropping Elephant、Patchwork，"
        "长期针对中国、巴基斯坦等亚洲地区开展以敏感信息窃取为主的网络间谍活动。"
        "2023 至 2025 年度公开 APT 研究材料均显示该组织仍保持活跃。"
        "结合本次事件中仿冒域名、C2 通联、跳板化路径和告警特征，本报告判定该事件与摩诃草组织活动存在较强关联。"
    )

    doc.add_heading("关键发现", level=2)
    for item in [
        "攻击者侧核心线索为 204.16.247.200、yangchong.org、annchenn.com，其中 annchenn.com 存在多条 A 记录解析。", 
        "39.100.86.118 在 2026-05-10 与 204.16.247.200 存在 TCP 通联，目的端口包括 12211、26263。",
        "39.170.9.163 是本次扩展分析中的关键汇聚节点，多条境外 C2/攻击 IP 与其发生双向或回连关系。",
        "告警侧出现挖矿协议 jsonrpc、成功事件挖矿等高危事件，源 IP 包含 157.173.123.165、45.82.252.241、91.208.162.16、37.221.67.181、46.101.158.213 等。",
        "受害侧访问量集中于 120.202.155.198、183.230.119.97、223.75.99.24、223.75.148.235 等地址，需结合资产归属继续核验。",
    ]:
        add_bullet(doc, item)

    doc.add_heading("二、溯源详细过程", level=1)
    doc.add_paragraph("总体溯源思路：以初始 IOC 为入口，先确认域名、IP、NetFlow 通联和 DNS 解析事实，再围绕上一跳/下一跳关系扩展 C2、跳板、受害访问源，最终形成攻击路径与归因判断。")
    add_picture(doc, find_file("攻击路径图", ".png"), width=5.4)
    add_caption(doc, "图 1 总体攻击路径图")

    doc.add_heading("（一）第一阶段：初始线索分析", level=2)
    doc.add_heading("1.阶段目标", level=3)
    doc.add_paragraph("确认外部情报给出的攻击者 IOC 是否在平台侧存在访问、解析或告警痕迹，并确定可扩展的分析入口。")
    doc.add_heading("2.分析过程", level=3)
    add_picture(doc, find_file("线索名称", ".png"), width=6.4)
    add_caption(doc, "图 2 初始线索列表")
    doc.add_paragraph("平台初始线索显示，204.16.247.200、yangchong.org、annchenn.com 被标注为攻击者；183.193.108.226、183.212.246.182、117.186.230.26 等被标注为受害者。该组线索构成本次事件的第一批输入。")
    add_picture(doc, find_file("annchenn域名", ".png"), width=6.4)
    add_caption(doc, "图 3 annchenn.com DNS 解析记录")
    doc.add_paragraph("DNS 解析数据显示，annchenn.com 在 2026-05-09 出现 A 记录请求，解析结果包含 221.179.155.209、221.179.155.193 及 IPv6 地址段，说明该域名在事件窗口内具备解析与访问活动。")
    doc.add_heading("3.特征总结", level=3)
    for item in [
        "初始攻击者 IOC 包含域名与 IP 两类，满足从 DNS、NetFlow、告警三类日志交叉验证的条件。",
        "域名命名与 APT 事件常见的仿冒/迷惑性基础设施模式一致，但单独域名证据不足以完成归因，需结合后续通联链路。",
    ]:
        add_bullet(doc, item)

    doc.add_heading("（二）第二阶段：通联与路径扩展", level=2)
    doc.add_heading("1.阶段目标", level=3)
    doc.add_paragraph("围绕 204.16.247.200 与相关访问源检索 NetFlow，确认攻击者基础设施与内外部节点之间的真实通信关系。")
    doc.add_heading("2.分析过程", level=3)
    add_picture(doc, find_file("netflow attack", ".png"), width=6.4)
    add_caption(doc, "图 4 39.100.86.118 访问 204.16.247.200 的 NetFlow 记录")
    doc.add_paragraph("NetFlow 记录显示，39.100.86.118 在 2026-05-10 通过 TCP 协议访问 204.16.247.200，源端口 42639，目的端口包括 12211、26263。该通信将初始攻击者 IP 与可继续追踪的上一跳节点建立关联。")

    edges = read_path_graph()
    add_table(
        doc,
        ["时间", "源节点", "目标节点", "关系说明"],
        [[t, s, d, "访问/通联"] for t, s, d in edges],
        widths=[1.35, 1.45, 1.45, 2.25],
    )
    doc.add_paragraph("攻击路径数据进一步显示，39.170.9.163 在 2026-06-02 00:15:47 前后访问多个境外节点；2026-06-04 多个境外节点回连或访问 39.170.9.163，形成以 39.170.9.163 为中心的汇聚关系。")
    doc.add_heading("3.特征总结", level=3)
    for item in [
        "204.16.247.200 是初始攻击者核心节点，39.100.86.118、117.159.39.226 与其存在直接访问关系。",
        "39.170.9.163 是二轮扩展中的关键节点，连接多个境外 IP，疑似承担跳板、受控主机或攻击链中转角色。",
    ]:
        add_bullet(doc, item)

    doc.add_heading("（三）第三阶段：告警与受害侧验证", level=2)
    doc.add_heading("1.阶段目标", level=3)
    doc.add_paragraph("利用告警日志和访问统计验证扩展节点的威胁属性，并梳理受影响访问源范围。")
    doc.add_heading("2.分析过程", level=3)
    add_picture(doc, find_file("3轮告警分析", ".png"), width=6.5)
    add_caption(doc, "图 5 三轮告警扩展分析")
    doc.add_paragraph("三轮告警分析显示，多条境外源 IP 对 39.170.9.163 触发挖矿协议 jsonrpc、成功事件挖矿等高危告警，危害等级为 3。其中 157.173.123.165 请求次数最高，达到 38708 次；45.82.252.241、91.208.162.16、37.221.67.181 等也存在较高频次。")

    victim_counts = read_victim_counts()
    add_table(
        doc,
        ["受害/访问源 IP", "请求次数"],
        victim_counts,
        widths=[3.4, 1.4],
    )
    doc.add_paragraph("访问统计显示，请求量集中在少数地址，120.202.155.198 与 183.230.119.97 请求次数显著高于其他节点。该现象可能对应集中访问、代理出口或受控访问行为，建议结合资产、业务与时间序列继续核验。")
    doc.add_heading("3.特征总结", level=3)
    for item in [
        "告警名称、目的节点、源 IP 与路径图中的扩展关系相互印证，支持 39.170.9.163 为重点处置对象。",
        "请求次数分布具有明显头部集中效应，应优先排查高请求量地址的主机进程、DNS 缓存、代理日志和历史外联记录。",
    ]:
        add_bullet(doc, item)

    doc.add_heading("三、溯源分析结论", level=1)
    doc.add_paragraph(
        "综合外部威胁情报、初始 IOC、NetFlow、DNS 解析、告警日志和攻击路径，本次事件可判断为与 APT-C-09（摩诃草）相关的攻击基础设施活动。"
        "归因置信度为中高：本地证据能够证明相关域名/IP 在事件窗口内存在通联与告警，公开情报能够支撑摩诃草组织长期使用仿冒域名、C2 基础设施和跳板化攻击路径的背景；"
        "但当前材料未包含样本哈希、恶意载荷代码相似性或攻击者操作手法细节，因此不宜表述为完全确定归因。"
    )
    doc.add_heading("处置建议", level=2)
    for item in [
        "对 204.16.247.200、yangchong.org、annchenn.com 以及附件中的扩展 IP 进行封禁、监测和历史回溯。",
        "重点排查 39.170.9.163、39.100.86.118、117.159.39.226 相关主机，确认是否存在异常进程、计划任务、WebShell、挖矿组件或代理隧道。",
        "对请求量排名靠前的受害/访问源 IP 做资产归属核验，结合主机 EDR、DNS、代理和边界防火墙日志还原首次访问时间与外联持续时间。",
        "保留并固化本次截图、路径 JSON、CSV、告警日志查询条件和平台导出记录，作为复盘与后续协查材料。",
    ]:
        add_number(doc, item)

    doc.add_heading("附件一 IOC 信息", level=1)
    ioc_rows = [
        ["1", "204.16.247.200", "IP", "攻击者核心节点", "初始线索、路径图"],
        ["2", "yangchong.org", "域名", "攻击者域名", "初始线索"],
        ["3", "annchenn.com", "域名", "攻击者域名", "初始线索、DNS 解析"],
        ["4", "39.170.9.163", "IP", "关键汇聚/中转节点", "路径图、告警"],
        ["5", "39.100.86.118", "IP", "访问 204.16.247.200 的上一跳", "NetFlow、路径图"],
        ["6", "117.159.39.226", "IP", "访问 204.16.247.200 的关联节点", "路径图"],
        ["7", "45.82.252.241", "IP", "境外 C2/告警节点", "路径图、告警"],
        ["8", "157.173.123.165", "IP", "境外告警高频节点", "路径图、告警"],
        ["9", "91.208.162.16", "IP", "境外 C2/告警节点", "路径图、告警"],
        ["10", "37.221.67.181", "IP", "境外 C2/告警节点", "路径图、告警"],
        ["11", "46.101.158.213", "IP", "境外攻击/垃圾邮件关联节点", "路径图、告警"],
        ["12", "121.41.107.34", "IP", "关联攻击节点", "路径图"],
    ]
    add_table(doc, ["序号", "IOC", "类型", "角色/说明", "证据来源"], ioc_rows, widths=[0.45, 1.55, 0.7, 2.2, 1.6])

    doc.add_heading("附件二 攻击者数量与列表", level=1)
    doc.add_paragraph("共涉及 12 个高置信攻击者/关联攻击基础设施 IOC，其中域名 2 个、IP 10 个。")
    add_table(doc, ["序号", "攻击者 IP 地址或域名"], [[r[0], r[1]] for r in ioc_rows], widths=[0.6, 3.2])

    doc.add_heading("附件三 受害者数量与列表", level=1)
    doc.add_paragraph(f"共涉及 {len(victim_counts)} 个受害/访问源 IP，按请求次数降序如下。")
    add_table(doc, ["序号", "受害 IP 地址", "请求次数"], [[i + 1, ip, c] for i, (ip, c) in enumerate(victim_counts)], widths=[0.55, 3.2, 1.2])

    doc.add_heading("附件四 参考情报来源", level=1)
    for item in [
        "360 APT 全景雷达：APT-C-09（摩诃草）组织画像，https://apt.360.net/report/apts/6.html",
        "360 2023 全球高级持续性威胁研究报告：APT-C-09 年度活动概述，https://cdn.isc.360.com/isc-cxo/2023APT_report.pdf",
        "2024 全球高级持续性威胁（APT）研究报告：APT-C-09 活动态势与攻击流程概述，https://lazarus.day/media/post/files/2025/02/11/2024%E5%B9%B4%E5%85%A8%E7%90%83%E9%AB%98%E7%BA%A7%E6%8C%81%E7%BB%AD%E6%80%A7%E5%A8%81%E8%83%81APT%E7%A0%94%E7%A9%B6%E6%8A%A5%E5%91%8A.pdf",
        "2025 年度全球 APT 威胁研究报告：APT-C-09（摩诃草）章节，https://lazarus.day/media/post/files/2026/02/02/2025%E5%B9%B4%E5%BA%A6%E5%85%A8%E7%90%83APT%E5%A8%81%E8%83%81%E7%A0%94%E7%A9%B6%E6%8A%A5%E5%91%8A.pdf",
    ]:
        add_bullet(doc, item)

    doc.save(OUT)
    print(OUT)


if __name__ == "__main__":
    build()
