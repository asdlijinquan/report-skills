# ThreatBook API Endpoints

## Credential Handling

Prefer:

```bash
set THREATBOOK_API_KEY=<key>
```

or, in PowerShell:

```powershell
$env:THREATBOOK_API_KEY = "<key>"
```

`config.json` can be used as a local fallback for multiple keys, but it must not be committed or published.

## Endpoint Map

| Capability | Script | Endpoint | Main Parameter |
| --- | --- | --- | --- |
| IP reputation | `ip_reputation.py` | `v3/scene/ip_reputation` | `resource=<ip>` |
| DNS compromise | `dns_compromise.py` | `v3/scene/dns` | `resource=<ip_or_domain>` |
| IP advanced query | `generate_ip_report.py` internal | `v3/ip/adv_query` | `ip=<ip>` |
| File upload | `file_upload.py` | `v3/file/upload` | file multipart |
| File report | `file_report.py` | `v3/file/report` | `hash=<hash>` |
| Multi-engine report | `file_multiengines.py` | `v3/file/report/multiengines` | `hash=<hash>` |

## Known Permission Behavior

- Some accounts cannot access IP reputation or advanced IP endpoints.
- `response_code: -1` usually means permission is insufficient.
- `response_code: -2` usually means the API method is unavailable or invalid for the account.
- Use browser collection when the API cannot return the needed data but the web page can.

## Output Handling

Keep complete JSON for auditability, but summarize the following fields first when present:

- `threat_level`
- `confidence`
- `tags`
- `judgments`
- `summary`
- `dns_records`
- `related_samples`
- `threat_types`
