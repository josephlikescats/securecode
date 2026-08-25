# SecureCode AI

SecureCode AI is a prototype DevSecOps scanner that pairs deterministic rule-based detection with an optional ML-assisted path. It provides an HTTP API (FastAPI) and a Vite + React dashboard for interactive review of scan results, remediation suggestions, test generation, and deterministic attack fingerprints used for verification.

## What this repository contains

- [API server entrypoint](src/api/main.py#L1) — FastAPI application exposing scan, test-generation, remediation, and attack-fingerprint endpoints
- [Vulnerability detection logic](src/models/vulnerability_detector.py#L1) — pattern heuristics plus optional zero-shot ML classification
- [Attack fingerprint generator](src/models/attack_fingerprint.py#L1) — deterministic test inputs derived from findings
- [React dashboard](src/web) — UI that talks to the backend (default base URL `http://127.0.0.1:8000`)
- [Sample vulnerable repo](sample_repos/demo-scan-repo/vulnerable.py#L1) — small example used for manual demos

## High-level architecture

SecureCode AI contains three main responsibilities:

- Scanner: reads code and files, applies pattern rules (and optionally ML) to produce `VulnerabilityFinding` objects.
- Generators: create remediation suggestions, unit-test scaffolds, and reproducible attack fingerprints from findings.
- UI & Integrations: dashboard for human review and integrations (GitHub scanning, CI stubs).

The FastAPI server is the single API surface; the client is a React app configured to talk to `http://127.0.0.1:8000` by default. See [src/api/main.py](src/api/main.py#L1) and [src/web/src/api/client.ts](src/web/src/api/client.ts#L1).

## Quick start (local)

Prerequisites

- Python 3.11+
- Git
- Node.js 16+ and npm

Backend (recommended for development)

PowerShell / Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn src.api.main:app --reload --host 127.0.0.1 --port 8000
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn src.api.main:app --reload --host 127.0.0.1 --port 8000
```

Open the API docs after the server starts:

- http://127.0.0.1:8000/docs
- http://127.0.0.1:8000/redoc

Frontend (development)

```powershell
cd src/web
npm ci
npm run dev
```

Then visit the dashboard at http://127.0.0.1:3000

Run tests

```powershell
python -m pytest -q
```

Run with Docker Compose (quick full-stack demo)

```powershell
docker compose up --build
```

This brings up the API (`:8000`), the web UI (`:3000`), and supporting infra (Postgres, Redis) as defined in `docker-compose.yml`.

## How the scanner works (detailed)

- Pattern heuristics: the `VulnerabilityDetector` scans code line-by-line for regex patterns (SQL injection, command injection, XSS, hardcoded secrets, path traversal, insecure deserialization, weak crypto, insecure randomness). See [src/models/vulnerability_detector.py](src/models/vulnerability_detector.py#L1).
- Optional ML: if `transformers` and `torch` are installed, the detector will create a zero-shot classifier pipeline and add ML-suggested findings. The ML behavior is opt-in and fails gracefully back to heuristics when dependencies are missing.
- Findings: each detection produces a `VulnerabilityFinding` (id, category, severity, snippet, line number, confidence, remediation). These are serialized by the API and returned to callers.

## Attack fingerprints — what they are and how they work

- Purpose: Attack fingerprints are deterministic, bounded verification inputs derived from a `VulnerabilityFinding`. They are not exploit payloads to be executed by the API — instead they are test artifacts intended to help you validate that a fix prevents the unsafe behavior while preserving expected functionality.
- Contents: a fingerprint includes `finding_id`, `source_location`, `sink_location`, `data_flow_path`, `vulnerability_type`, `security_invariant`, `patch_diff_signature`, `malicious_inputs`, `benign_inputs`, `expected_pre_patch_behavior`, and `expected_post_patch_behavior`. The legacy `vulnerability_id`, `attack_type`, and `expected_safe_behavior` fields remain available for existing clients.
- Patch awareness: provide `original_code` and `patched_code`, or a unified `patch_diff`, to bind the contract to a specific change. The diff is represented by a SHA256 signature; no patch context is reported as `unavailable` rather than guessed.
- Determinism: the fingerprint ID is `af_` plus the first 16 characters of the SHA256 hash of the canonical fingerprint contract. Identical finding, path, patch, and inputs produce the same ID across runs; changing the patch changes the ID.
- Mapping: common categories are mapped to templates (e.g., injection → SQL payloads such as "' OR '1'='1"; command injection → "; id", "$(whoami)"; XSS → "<script>alert(1)</script>"). The generator lives in [src/models/attack_fingerprint.py](src/models/attack_fingerprint.py#L1).

Every `/api/v1/scan` response now includes a `fingerprints` array with one contract per returned finding. Batch, file, and project scans expose the same field. The `/api/v1/attack-fingerprints` endpoint additionally accepts `original_code`, `patched_code`, `patch_diff`, and `file_path` when a caller already has findings.

## Demonstration: generating and using an attack fingerprint

1. Start the backend (see Quick start). Ensure the server is reachable at `http://127.0.0.1:8000`.
2. Scan an example vulnerable file. You can POST a code snippet to `/api/v1/scan` using `curl` or PowerShell. Example (bash):

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"code":"$(cat sample_repos/demo-scan-repo/vulnerable.py)","language":"python"}' | jq
```

Look for the returned `findings` array. Each item is a `VulnerabilityFinding` (example id `command_injection_3`).

3. Generate a patch-aware fingerprint for a finding by POSTing the findings list and patch context to `/api/v1/attack-fingerprints`:

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/attack-fingerprints \
  -H "Content-Type: application/json" \
  -d '{"findings": [<PASTE_ONE_FINDING_JSON_HERE>], "file_path":"users.py", "original_code":"<OLD_CODE>", "patched_code":"<NEW_CODE>"}' | jq
```

The response contains the source-to-sink path, invariant, patch signature, malicious and benign inputs, and pre/post-patch expectations. The API only generates artifacts; it never executes the inputs.

4. Demonstrate a safe verification flow (recommended approach — do not execute untrusted payloads in production):

- Create a small unit test that invokes the vulnerable path in a controlled environment (local function call, not a running production service).
- Use each `malicious_input` and assert the behavior matches `expected_safe_behavior` (for instance, the function returns an error or input is sanitized). Use `benign_inputs` to assert normal functionality is preserved.

Example pseudocode for a safe test (Python):

```python
from sample_repos.demo_scan_repo.vulnerable import run_command

def test_command_injection_patched():
    # Patch or wrap run_command so it does not execute shell commands
    safe_result = run_command('normal-input')
    assert safe_result == 'expected result'
    for payload in ['; id', '$(whoami)']:
        result = run_command(payload)
        assert 'rejected' in result or result == 'safe'
```

Notes: the codebase intentionally treats fingerprints as verification helpers — the API will NOT run attacker inputs for you. If you need an executable harness, build a sandboxed test harness and review payloads carefully before running.

## CI integration

The [security scan workflow](.github/workflows/security-scan.yml) generates a fingerprint for every finding and stores it in `security-scan-results.json` as the finding's `fingerprint` object. The JSON and Markdown summary are uploaded as the `security-scan-results` artifact and included in pull request reporting. CI generation uses the current scanned code; a patch-bound contract can be generated by passing the before/after code or diff to the API endpoint above, then used by a reviewed, sandboxed regression test.

## Example: manual patch and verification

1. Find the vulnerable code in [sample_repos/demo-scan-repo/vulnerable.py](sample_repos/demo-scan-repo/vulnerable.py#L1).
2. Replace the unsafe `os.system(f"ls {user_input}")` with a safe call such as `subprocess.run(["ls", user_input], shell=False)` or validate `user_input` strictly.
3. Re-run the scanner and confirm the finding disappears: POST the same code snippet to `/api/v1/scan` and check `has_issues`.
4. Optionally generate a fingerprint and use it as the basis for a unit test as described above.

## API quick references

- `POST /api/v1/scan` — body: `{ "code": "...", "language": "python", "original_code": "...", "patched_code": "..." }` returns findings and one `fingerprints` entry per finding.
- `POST /api/v1/attack-fingerprints` — body: `{ "findings": [ ... ], "original_code": "...", "patched_code": "..." }` returns patch-aware `fingerprints` ready for verification.

## Troubleshooting

- If the ML classifier does not load, check that `torch` and `transformers` are installed. The system will still work with pattern heuristics.
- If you see encoding errors when scanning files, ensure you open files with UTF-8 or pass binary-safe content to the file upload endpoint.

## License

MIT License
