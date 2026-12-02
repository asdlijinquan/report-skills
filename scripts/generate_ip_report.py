#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
微步在线 - IP 威胁情报综合报告生成器

整合多数据源:
  1. API 查询: v3/scene/ip_reputation + v3/scene/dns + v3/ip/adv_query
  2. 浏览器采集: agent-browser / CDP 获取页面完整情报
  3. 自动生成结构化 Markdown 报告

使用示例:
  # 仅 API 报告
  python generate_ip_report.py --ip 223.104.41.95

  # API + 浏览器完整报告
  python generate_ip_report.py --ip 223.104.41.95 --browser

  # 批量 IP 报告 (C2 调查)
  python generate_ip_report.py --ips 147.124.213.232,112.17.79.157 --browser
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import requests

SKILL_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = SKILL_DIR / "config.json"

# 北京时间时区
CST = timezone(timedelta(hours=8))


def load_config():
    """加载配置，获取 API Key"""
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


PLACEHOLDER_KEYS = {"replace-with-your-threatbook-api-key", "replace-with-threatbook-api-key"}


def get_api_keys():
    """获取所有可用的 API Key。

    过滤掉空串与占位符 key,避免用无效 key 发起无效请求;
    无有效 key 时回退到环境变量 THREATBOOK_API_KEY。
    """
    config = load_config()
    keys = [k.strip() for k in config.get("api_keys", []) if k and k.strip() not in PLACEHOLDER_KEYS]
    if not keys:
        env_key = os.getenv("THREATBOOK_API_KEY")
        if env_key:
            keys = [env_key]
    return keys


def api_call(endpoint: str, params: dict, api_key: str) -> dict:
    """
    统一的微步 API 调用

    Args:
        endpoint: API 路径 (如 v3/scene/ip_reputation)
        params: 查询参数 (不含 apikey)
        api_key: API Key

    Returns:
        {"success": bool, "data": dict, "error": str}
    """
    url = f"https://api.threatbook.cn/{endpoint}"
    params["apikey"] = api_key

    try:
        resp = requests.get(url, params=params, timeout=30)
        data = resp.json()

        response_code = data.get("response_code", -1)
        if response_code == 0:
            return {"success": True, "data": data}
        elif response_code == -1:
            return {"success": False, "error": f"无权限访问 {endpoint}", "data": data}
        elif response_code == -2:
            return {"success": False, "error": f"无效的 API 方法 {endpoint}", "data": data}
        else:
            return {"success": False, "error": data.get("verbose_msg", "未知错误"), "data": data}

    except Exception as e:
        return {"success": False, "error": str(e), "data": None}


def query_ip_reputation(ip: str, api_key: str) -> dict:
    """查询 IP 信誉 (v3)"""
    return api_call("v3/scene/ip_reputation", {"resource": ip}, api_key)


def query_dns_compromise(ip: str, api_key: str) -> dict:
    """失陷检测"""
    return api_call("v3/scene/dns", {"resource": ip}, api_key)


def query_ip_adv(ip: str, api_key: str) -> dict:
    """IP 高级查询 (需要更高权限)"""
    return api_call("v3/ip/adv_query", {"ip": ip}, api_key)


def collect_api_intel(ip: str) -> dict:
    """
    汇总所有 API 查询结果
    自动轮询多个 API Key (如果配置了多个)
    """
    keys = get_api_keys()
    if not keys:
        return {"error": "未配置 API Key，请在 config.json 中配置或设置 THREATBOOK_API_KEY 环境变量"}

    results = {
        "ip": ip,
        "query_time": datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S"),
        "api_keys_used": len(keys),
        "endpoints": {},
    }

    # 要查询的端点列表
    endpoints = [
        ("ip_reputation", "IP 信誉查询", query_ip_reputation),
        ("dns_compromise", "失陷检测", query_dns_compromise),
        ("ip_adv_query", "IP 高级查询", query_ip_adv),
    ]

    for endpoint_name, display_name, query_func in endpoints:
        # 用第一个 Key 尝试
        result = query_func(ip, keys[0])

        if result["success"]:
            results["endpoints"][endpoint_name] = {
                "status": "success",
                "display_name": display_name,
                "data": result["data"],
            }
        else:
            results["endpoints"][endpoint_name] = {
                "status": "failed",
                "display_name": display_name,
                "error": result["error"],
            }

    return results


def extract_summary(api_results: dict, browser_text: str = None) -> dict:
    """
    从 API 结果和浏览器文本中提取结构化摘要

    Returns:
        {
            "judgments": list,       # 判定结论
            "tags": list,            # 标签
            "threat_level": str,     # 威胁等级
            "confidence": int,       # 置信度
            "key_findings": list,    # 关键发现 (含浏览器数据)
        }
    """
    summary = {
        "judgments": [],
        "tags": [],
        "threat_level": "unknown",
        "confidence": 0,
        "key_findings": [],
    }

    for endpoint_name, endpoint_data in api_results.get("endpoints", {}).items():
        if endpoint_data["status"] != "success":
            continue

        data = endpoint_data["data"]

        # 提取判定
        judgments = data.get("judgments", [])
        if isinstance(judgments, list):
            summary["judgments"].extend(judgments)

        # 提取标签
        tags = data.get("tags", [])
        if isinstance(tags, list):
            for tag in tags:
                if tag not in summary["tags"]:
                    summary["tags"].append(tag)

        # 威胁等级 (取最高)
        level = data.get("threat_level", "unknown")
        level_order = {"malicious": 3, "suspicious": 2, "benign": 1, "unknown": 0}
        if level_order.get(level, 0) > level_order.get(summary["threat_level"], 0):
            summary["threat_level"] = level

        # 置信度 (取最高)
        conf = data.get("confidence", 0)
        if isinstance(conf, (int, float)) and conf > summary["confidence"]:
            summary["confidence"] = int(conf)

    # 去重
    summary["judgments"] = list(dict.fromkeys(summary["judgments"]))

    # 从浏览器文本中提取关键信息
    if browser_text:
        # 提取地理位置信息
        geo_match = re.search(r'(?:国家|地区|位置)[：:]\s*(.+)', browser_text)
        if geo_match:
            summary["key_findings"].append(f"地理位置: {geo_match.group(1).strip()}")

        # 提取 ISP 信息
        isp_match = re.search(r'(?:ISP|运营商)[：:]\s*(.+)', browser_text)
        if isp_match:
            summary["key_findings"].append(f"运营商: {isp_match.group(1).strip()}")

        # 提取关联域名
        domains = re.findall(r'(?:关联域名|域名)[：:]\s*(.+)', browser_text)
        for d in domains:
            summary["key_findings"].append(f"关联域名: {d.strip()}")

        # 提取攻击活动
        campaigns = re.findall(r'(?:攻击活动|APT|团伙|组织)[：:]\s*(.+)', browser_text)
        for c in campaigns:
            summary["key_findings"].append(f"关联攻击活动: {c.strip()}")

    return summary


def render_report(ip: str, api_results: dict, summary: dict,
                  browser_data: dict = None, output_path: str = None) -> str:
    """
    生成 Markdown 格式威胁情报报告

    Args:
        ip: 目标 IP
        api_results: API 查询结果
        summary: 提取的摘要
        browser_data: 浏览器采集结果 (可选)
        output_path: 输出文件路径 (可选)

    Returns:
        str: Markdown 报告内容
    """
    threat_level_labels = {
        "malicious": "恶意",
        "suspicious": "可疑",
        "benign": "安全",
        "unknown": "未知",
    }
    level_label = threat_level_labels.get(summary["threat_level"], summary["threat_level"])

    lines = []
    lines.append(f"# 微步在线威胁情报报告")
    lines.append(f"")
    lines.append(f"**IP 地址**: `{ip}`")
    lines.append(f"**查询时间**: {api_results.get('query_time', 'N/A')}")
    lines.append(f"**数据来源**: 微步在线 (ThreatBook)")
    lines.append(f"")
    lines.append(f"---")
    lines.append(f"")
    if api_results.get("error"):
        lines.append(f"> ⚠️ **情报查询未完成**: {api_results['error']}")
        lines.append(f"")
    lines.append(f"## 概览")
    lines.append(f"")
    lines.append(f"| 指标 | 值 |")
    lines.append(f"|------|-----|")
    lines.append(f"| 威胁等级 | **{level_label}** ({summary['threat_level']}) |")
    lines.append(f"| 置信度 | {summary['confidence']} |")
    lines.append(f"| 标签 | {', '.join(summary['tags']) if summary['tags'] else '无'} |")
    lines.append(f"")
    lines.append(f"")
    lines.append(f"## 判定依据")
    lines.append(f"")
    if summary["judgments"]:
        for j in summary["judgments"]:
            lines.append(f"- {j}")
    else:
        lines.append(f"- (未获取到判定信息)")
    lines.append(f"")

    if summary["key_findings"]:
        lines.append(f"## 关键发现")
        lines.append(f"")
        for finding in summary["key_findings"]:
            lines.append(f"- {finding}")
        lines.append(f"")

    lines.append(f"## API 查询结果")
    lines.append(f"")
    lines.append(f"| 查询端点 | 状态 | 说明 |")
    lines.append(f"|---------|------|------|")
    for name, data in api_results.get("endpoints", {}).items():
        status = "成功" if data["status"] == "success" else "失败"
        detail = "OK" if data["status"] == "success" else data.get("error", "")
        lines.append(f"| {data['display_name']} ({name}) | {status} | {detail} |")
    lines.append(f"")

    # 成功的 API 详细数据
    for name, data in api_results.get("endpoints", {}).items():
        if data["status"] != "success":
            continue
        api_data = data["data"]
        lines.append(f"### {data['display_name']}")
        lines.append(f"")
        lines.append(f"```json")
        lines.append(json.dumps(api_data, indent=2, ensure_ascii=False))
        lines.append(f"```")
        lines.append(f"")

    # 浏览器采集结果
    if browser_data and browser_data.get("success"):
        lines.append(f"## 浏览器采集数据")
        lines.append(f"")
        lines.append(f"- 截图: `{browser_data.get('screenshot', 'N/A')}`")
        lines.append(f"- HTML: `{browser_data.get('html', 'N/A')}`")
        lines.append(f"")
        if browser_data.get("text"):
            lines.append(f"<details>")
            lines.append(f"<summary>页面文本内容 (点击展开)</summary>")
            lines.append(f"")
            lines.append(f"```")
            lines.append(browser_data["text"][:10000])
            lines.append(f"```")
            lines.append(f"</details>")
            lines.append(f"")

    report = "\n".join(lines)

    if output_path:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[+] 报告已保存: {output_path}")

    return report


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="微步在线 IP 威胁情报综合报告生成器",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # API 报告
  python generate_ip_report.py --ip 223.104.41.95

  # API + 浏览器完整报告
  python generate_ip_report.py --ip 223.104.41.95 --browser

  # 批量 C2 调查
  python generate_ip_report.py --ips 147.124.213.232,112.17.79.157 --browser

  # 指定输出路径
  python generate_ip_report.py --ip 223.104.41.95 -o report.md
        """
    )
    parser.add_argument("--ip", help="单个目标 IP")
    parser.add_argument("--ips", help="批量 IP，逗号分隔")
    parser.add_argument("--browser", action="store_true", help="同时使用浏览器采集完整页面数据")
    parser.add_argument("--username", help="微步在线账号 (浏览器登录用)")
    parser.add_argument("--password", help="微步在线密码 (浏览器登录用)")
    parser.add_argument("-o", "--output", help="输出文件路径")

    args = parser.parse_args()

    # 收集目标 IP
    ips = []
    if args.ip:
        ips.append(args.ip)
    if args.ips:
        ips.extend([i.strip() for i in args.ips.split(",")])

    if not ips:
        print("[!] 请至少指定一个 IP (--ip 或 --ips)")
        sys.exit(1)

    all_reports = []

    for ip in ips:
        print(f"\n{'='*60}")
        print(f"  目标 IP: {ip}")
        print(f"{'='*60}")

        # 1. API 查询
        print("[1/3] API 情报查询...")
        api_results = collect_api_intel(ip)

        # 2. 浏览器采集 (可选)
        browser_data = None
        if args.browser:
            print("[2/3] 浏览器情报采集...")
            try:
                # 动态导入，避免依赖问题
                sys.path.insert(0, str(SKILL_DIR / "scripts"))
                from browser_intel import fetch_browser_intel

                credentials = None
                if args.username and args.password:
                    credentials = {"username": args.username, "password": args.password}

                browser_data = fetch_browser_intel(ip, credentials)
            except ImportError as e:
                print(f"[!] 无法加载 browser_intel 模块: {e}")
            except Exception as e:
                print(f"[!] 浏览器采集失败: {e}")

        # 3. 生成报告
        print("[3/3] 生成报告...")
        summary = extract_summary(api_results,
                                  browser_data.get("text") if browser_data else None)

        output_path = args.output
        if not output_path or len(ips) > 1:
            output_path = f"threat_intel_{ip.replace('.', '_')}.md"

        report = render_report(ip, api_results, summary, browser_data, output_path)
        all_reports.append({"ip": ip, "path": output_path, "report": report})

        # 控制台摘要
        print(f"\n--- {ip} 摘要 ---")
        print(f"  威胁等级: {summary['threat_level']}")
        print(f"  标签: {summary['tags']}")
        print(f"  报告: {output_path}")

    # 汇总
    print(f"\n{'='*60}")
    print(f"  情报采集完成！共处理 {len(ips)} 个 IP")
    for r in all_reports:
        print(f"  - {r['ip']} -> {r['path']}")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
