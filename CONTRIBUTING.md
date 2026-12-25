# Contributing

Contributions are welcome! Whether you are fixing a bug, improving documentation, or adding a new official asset-search API adapter, please follow these guidelines.

## Development Setup

```bash
git clone https://github.com/VictorAzariah/surface-ip-inventory.git
cd surface-ip-inventory
python3 -m venv .venv
source .venv/bin/activate  # Windows: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -v
```

## Adding a New Provider Adapter

1. Create a module under `surface_ip_inventory/providers/<name>.py` subclassing `BaseProvider` from `surface_ip_inventory/providers/base.py`.
2. Use only **official documented APIs** and standard authentication via environment variables (no HTML scraping or browser cookies).
3. Handle pagination, timeouts, rate limits, malformed responses, and secret redaction via `BaseProvider._request_json`.
4. Do not fabricate per-IP facet counts when an API does not provide them.
5. Register the adapter in `surface_ip_inventory/providers/__init__.py`, add env placeholders to `.env.example`, and document it in `README.md`.
6. Add mocked HTTP unit tests (`httpx.MockTransport`) under `tests/` — **never make real API calls in tests**.

## Security & Scope Rules

- Never commit `.env` files, API keys, personal access tokens, private `scope.json` files, or real target results.
- Do not weaken `scope.json` validation (when supplied) or authorization confirmation.
- Keep this tool strictly passive (official API queries only — no active scanning or exploitation).

## Pull Requests

1. Fork the repository and create a feature branch from `main`.
2. Ensure `pytest -v` passes locally with zero real network calls.
3. Open a clear pull request describing the change and why it helps.
