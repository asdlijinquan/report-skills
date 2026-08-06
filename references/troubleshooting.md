# Troubleshooting

## API Key Missing

Set `THREATBOOK_API_KEY` or create a local `config.json`. Prefer environment variables for normal use.

## API Permission Failure

If an endpoint returns `response_code: -1` or an insufficient-permission message:

1. Record the endpoint failure in the report.
2. Try the baseline endpoints that the account can access.
3. Use `--browser` when page-level intelligence is available.

## Browser Login Failure

Try these in order:

1. Provide `--username` and `--password`.
2. Log in manually through Chrome and use `--cdp`.
3. Confirm Chrome was started with `--remote-debugging-port=9222`.
4. Close existing Chrome instances before retrying profile-based or CDP collection.

## Dependency Issues

Install Python dependencies:

```bash
pip install requests playwright
playwright install chromium
```

Install browser automation only when needed:

```bash
npm install -g agent-browser
agent-browser install
```

## Report Quality Checks

- Are all conclusions backed by a listed source?
- Are failed endpoints and missing coverage disclosed?
- Are IP/domain/hash indicators normalized?
- Are raw API/browser artifacts kept separate from conclusions?
