#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
微步在线 - 浏览器方式采集 IP 完整威胁情报
适用场景: API 权限不足或需要获取页面级完整情报时使用

支持三种接入模式:
  1. agent-browser (推荐，自动安装 Chromium，无需系统 Chrome)
  2. CDP 连接 (连接已运行的带远程调试的 Chrome)
  3. 脚本安装 agent-browser (首次自动安装)

认证策略 (按优先级):
  A. Chrome Profile 已登录 -> 自动复用登录态
  B. 无登录态 -> 通过 agent-browser 填写密码登录
"""

import argparse
import json
import os
import subprocess
import sys
import time
import re
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = SKILL_DIR / "config.json"


def load_config():
    """加载配置文件中的 API Keys 和凭证"""
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def check_agent_browser():
    """检查 agent-browser 是否可用"""
    try:
        result = subprocess.run(
            ["agent-browser", "--version"],
            capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def install_agent_browser():
    """安装 agent-browser"""
    print("[*] 安装 agent-browser...")
    try:
        # 先检查 node 可用
        node_path = os.path.expandvars(
            r"C:\Users\admin\.workbuddy\binaries\node\versions\22.22.2\node.exe"
        )
        npm_path = node_path.replace("node.exe", "npm.cmd").replace("node", "npm")

        # 全局安装
        subprocess.run(
            [npm_path, "install", "-g", "agent-browser"],
            check=True, timeout=120, capture_output=True
        )
        # 安装 Chromium
        subprocess.run(
            ["agent-browser", "install"],
            check=True, timeout=300, capture_output=True
        )
        print("[*] agent-browser 安装完成")
        return True
    except Exception as e:
        print(f"[!] 安装失败: {e}")
        return False


def run_agent_browser_cmd(cmd: list, timeout: int = 30):
    """执行 agent-browser 命令"""
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout
    )
    if result.returncode != 0 and result.stderr:
        print(f"  [!] {result.stderr.strip()}")
    return result.stdout.strip(), result.returncode


def try_agent_browser(ip: str, credentials: dict = None):
    """
    使用 agent-browser 获取 IP 完整情报页面

    Args:
        ip: 目标 IP 地址
        credentials: {"username": "手机号/邮箱", "password": "密码"} 或 None

    Returns:
        dict: {"success": bool, "text": str, "screenshot": str, "html": str}
    """
    output_dir = Path.cwd()
    target_url = f"https://x.threatbook.com/v5/ip/{ip}"

    print(f"[*] agent-browser 模式: {target_url}")

    # Step 1: 打开页面
    stdout, rc = run_agent_browser_cmd(["agent-browser", "open", target_url])
    if "login" in stdout.lower() or "passport" in stdout.lower():
        print("[*] 需要登录...")

        if not credentials:
            print("[!] 未提供登录凭证，无法自动登录")
            run_agent_browser_cmd(["agent-browser", "close"])
            return {"success": False, "error": "需要登录凭证", "need_login": True}

        # Step 2: 切换到密码登录
        print("[*] 切换到密码登录...")
        run_agent_browser_cmd(["agent-browser", "snapshot", "-i"])
        run_agent_browser_cmd(["agent-browser", "click", "e2"])
        time.sleep(2)

        # Step 3: 填入凭证
        print("[*] 填入登录凭证...")
        run_agent_browser_cmd([
            "agent-browser", "fill", "e13", credentials["username"]
        ])
        run_agent_browser_cmd([
            "agent-browser", "fill", "e15", credentials["password"]
        ])
        time.sleep(1)

        # Step 4: 点击登录
        print("[*] 点击登录...")
        run_agent_browser_cmd(["agent-browser", "click", "e8"])
        time.sleep(5)

        # Step 5: 验证是否登录成功，重新导航到目标页面
        run_agent_browser_cmd(["agent-browser", "open", target_url])
        time.sleep(3)

    # 最终检查是否还在登录页
    stdout, _ = run_agent_browser_cmd(["agent-browser", "get", "url"])
    if "login" in stdout.lower() or "passport" in stdout.lower():
        print("[!] 登录失败，仍在登录页")
        run_agent_browser_cmd(["agent-browser", "close"])
        return {"success": False, "error": "登录失败"}

    print("[*] 已进入情报页面，提取数据...")

    # 等待页面加载
    run_agent_browser_cmd(["agent-browser", "wait", "2000"])

    # 截图
    screenshot_path = str(output_dir / f"threatbook_{ip}.png")
    run_agent_browser_cmd(["agent-browser", "screenshot", screenshot_path])
    print(f"  [+] 截图: {screenshot_path}")

    # 提取 HTML
    html_content, _ = run_agent_browser_cmd(["agent-browser", "get", "html"])
    html_path = str(output_dir / f"threatbook_{ip}.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"  [+] HTML: {html_path}")

    # 提取文字
    text_content, _ = run_agent_browser_cmd(["agent-browser", "get", "text"])
    text_path = str(output_dir / f"threatbook_{ip}.txt")
    with open(text_path, "w", encoding="utf-8") as f:
        f.write(text_content)
    print(f"  [+] 文本: {text_path} ({len(text_content)} chars)")

    run_agent_browser_cmd(["agent-browser", "close"])

    return {
        "success": True,
        "text": text_content,
        "screenshot": screenshot_path,
        "html": html_path,
    }


def try_cdp_connect(ip: str, port: int = 9222):
    """
    通过 CDP 连接已运行的 Chrome 获取情报
    需要提前启动: chrome --remote-debugging-port=9222
    """
    try:
        from playwright.async_api import async_playwright
        import asyncio
    except ImportError:
        print("[!] playwright 未安装，跳过 CDP 模式")
        return {"success": False, "error": "playwright 未安装"}

    async def _extract():
        async with async_playwright() as p:
            browser = await p.chromium.connect_over_cdp(
                f"http://localhost:{port}"
            )
            page = await browser.contexts[0].new_page()

            target_url = f"https://x.threatbook.com/v5/ip/{ip}"
            await page.goto(target_url, timeout=30000)
            await page.wait_for_load_state("networkidle")
            await page.wait_for_timeout(3000)

            url = page.url
            if "login" in url.lower() or "passport" in url.lower():
                await browser.close()
                return {"success": False, "error": "需要登录", "need_login": True}

            output_dir = Path.cwd()

            # 截图
            screenshot_path = str(output_dir / f"threatbook_{ip}.png")
            await page.screenshot(path=screenshot_path, full_page=True)

            # HTML
            html_content = await page.content()
            html_path = str(output_dir / f"threatbook_{ip}.html")
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_content)

            # 文本
            text_content = await page.inner_text("body")
            text_path = str(output_dir / f"threatbook_{ip}.txt")
            with open(text_path, "w", encoding="utf-8") as f:
                f.write(text_content)

            await browser.close()
            return {
                "success": True,
                "text": text_content,
                "screenshot": screenshot_path,
                "html": html_path,
            }

    return asyncio.run(_extract())


def fetch_browser_intel(ip: str, credentials: dict = None):
    """
    综合浏览器情报采集入口:
    1. 优先尝试 agent-browser（自管理 Chromium）
    2. 回退到 CDP 连接系统 Chrome
    """
    # 检查 agent-browser
    if check_agent_browser():
        print("[*] 使用 agent-browser")
        return try_agent_browser(ip, credentials)

    # 尝试安装
    print("[*] agent-browser 未安装，尝试安装...")
    if install_agent_browser():
        return try_agent_browser(ip, credentials)

    # 尝试 CDP
    print("[*] 尝试 CDP 连接...")
    result = try_cdp_connect(ip)
    if result.get("success"):
        return result

    # 所有方案失败
    print("[!] 所有浏览器方案失败")
    print(f"[!] 请手动访问: https://x.threatbook.com/v5/ip/{ip}")
    return {"success": False, "error": "所有浏览器方案失败"}


def main():
    parser = argparse.ArgumentParser(
        description="微步在线浏览器情报采集",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 仅使用 agent-browser (无需凭证，前提是已登录)
  python browser_intel.py --ip 223.104.41.95

  # 带登录凭证自动登录
  python browser_intel.py --ip 223.104.41.95 --username admin@example.com --password xxx

  # 使用 CDP 连接已运行的 Chrome
  python browser_intel.py --ip 223.104.41.95 --cdp --cdp-port 9222
        """
    )
    parser.add_argument("--ip", required=True, help="目标 IP 地址")
    parser.add_argument("--username", help="微步在线账号 (手机号/邮箱)")
    parser.add_argument("--password", help="微步在线密码")
    parser.add_argument("--cdp", action="store_true", help="仅使用 CDP 模式")
    parser.add_argument("--cdp-port", type=int, default=9222, help="CDP 端口")

    args = parser.parse_args()

    if args.cdp:
        result = try_cdp_connect(args.ip, args.cdp_port)
    else:
        credentials = None
        if args.username and args.password:
            credentials = {"username": args.username, "password": args.password}
        result = fetch_browser_intel(args.ip, credentials)

    if result.get("success"):
        print(f"\n[+] 情报采集完成")
        print(f"  截图: {result.get('screenshot')}")
        print(f"  文本: {result['text'][:200]}...")
    else:
        print(f"\n[-] 采集失败: {result.get('error')}")
        if result.get("need_login"):
            print("[*] 提示: 请添加 --username 和 --password 参数，或提前在 Chrome 登录后使用 --cdp 模式")
        sys.exit(1)


if __name__ == "__main__":
    main()
