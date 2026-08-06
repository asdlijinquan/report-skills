# Browser Collection

Use browser collection when API access is insufficient or the ThreatBook web page contains richer intelligence than the API response.

## Modes

| Mode | When to Use |
| --- | --- |
| `agent-browser` | Default automatic browser mode when available. |
| CDP | Use when the user has already logged in through Chrome and exposes `--remote-debugging-port=9222`. |
| Manual browser visit | Use only as a fallback when automation cannot log in or collect the page. |

## Commands

```bash
python scripts/browser_intel.py --ip 223.104.41.95
python scripts/browser_intel.py --ip 223.104.41.95 --username user@example.com --password "$THREATBOOK_PASSWORD"
python scripts/browser_intel.py --ip 223.104.41.95 --cdp --cdp-port 9222
```

For CDP mode, start Chrome separately with remote debugging enabled, then log in to ThreatBook before running the script.

## Collected Files

Browser mode may write these files in the current working directory:

- `threatbook_<ip>.png`
- `threatbook_<ip>.html`
- `threatbook_<ip>.txt`

Use text and HTML for evidence extraction. Use screenshots only when the user wants visual evidence or the page layout matters.
