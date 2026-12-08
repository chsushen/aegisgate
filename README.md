# 🛡️ AegisGate

[![CI](https://github.com/chsushen/aegisgate/actions/workflows/ci.yml/badge.svg)](https://github.com/chsushen/aegisgate/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%20|%203.11%20|%203.12%20|%203.13-blue.svg?logo=python)](https://python.org)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

> **Local secret scanner, pre-commit hook and LLM-request proxy, using regex patterns, Python AST and Shannon entropy.**  
> Intercepts source code, Git commits, and outgoing LLM completion payloads (`/v1/chat/completions`) to detect, mask, or block hardcoded API keys, bearer tokens, and credentials before they hit public model providers or remote Git repositories.

---

## ⚠️ The Problem

AI coding tools and LLM scripts can end up sending code that contains hardcoded keys, tokens or connection strings to a remote model provider, and secrets also get committed to Git by accident. AegisGate tries to catch these locally before they leave your machine.

> **Limitations.** Detection is pattern- and entropy-based, so it can miss secrets that match no pattern and can flag harmless random-looking strings. It is a safety net, not a guarantee. The proxy only covers OpenAI-compatible `/v1/chat/completions` requests.

---

## 🏛️ System Architecture

```text
[ Developer / Cursor / Claude Code ]
                 │
                 │  HTTP POST /v1/chat/completions (OpenAI SDK / LangChain / IDE)
                 ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         AEGISGATE SECURITY FIREWALL                         │
│                                                                             │
│  1. Ingress Payload Inspection                                              │
│     ├── OpenAI-Compatible Reverse Proxy & Git Pre-Commit Hook               │
│     └── JSON Parser & AST Source Code Boundary Isolator                     │
│                                                                             │
│  2. Multi-Stage Detection Pipeline                                          │
│     ├── Known Regex Signatures (AWS, GitHub PAT, OpenAI, Google, JWT, SSH) │
│     ├── Compiler-Level AST Scanner (Python assignments, dicts, kwargs)     │
│     └── Shannon Entropy Windowing (H(X) >= 4.2 bits/char, sliding spans)    │
│                                                                             │
│  3. Auto-fix & Policy Engine                                                │
│     ├── Auto-fix: move secrets to .env, update .gitignore, rewrite code     │
│     ├── Policy Verdict: [ MASK ] vs [ BLOCK ]                               │
│     └── Structural Integrity Re-validation (JSON syntax & Python AST parse) │
│         ├── If Syntax Corrupted  ──► HTTP 400 Hard Block (Zero Malformed)   │
│         └── If Syntax Preserved  ──► Stream Redacted Body to Upstream       │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       │  Sanitized Payload (Zero Leaks)
                                       ▼
                     [ Upstream LLM (OpenAI / Anthropic) ]
```

---

## ⚡ 60-Second Quickstart

```bash
# Install AegisGate
pip install aegisgate

# Run an instant credential audit on a file or directory
aegisgate scan demo/sample_payload.py

# Auto-fix: move hardcoded credentials to .env and rewrite the code to read them
aegisgate heal demo/sample_payload.py --dry-run
```

<p align="center">
  <img src="assets/demo.gif" alt="AegisGate auto-fix demo" width="850">
</p>

---

## 💻 CLI Reference

### 1. Static Directory & File Scanner (`aegisgate scan`)

```bash
# Scan a single file with interactive diagnostic output
aegisgate scan demo/sample_payload.py

# Machine-readable JSON output for automated CI pipelines
aegisgate scan demo/sample_payload.py --format json

# Strict blocking mode (exits with code 1 upon secret detection)
aegisgate scan src/ --mode block

# Scan standard input pipe (e.g. inspecting shell environment dumps)
cat .env | aegisgate scan -
```

### 2. Auto-fix (`aegisgate heal`)

Automatically migrate hardcoded credentials out of your codebase into secure `.env` variables without breaking syntax:

```bash
# Preview proposed AST code changes and unified diffs without modifying files
aegisgate heal src/ --dry-run

# Apply self-healing: extracts secrets to .env, adds .env to .gitignore, and rewrites AST
aegisgate heal src/

# Specify custom environment file
aegisgate heal src/ --env-file .env.local
```

**What `aegisgate heal` does (deterministic, no LLM):**
1. **Extracts hardcoded credentials** into `.env` with canonical variable naming (e.g. `OPENAI_API_KEY="sk-..."`, `AWS_ACCESS_KEY_ID="AKIA..."`).
2. **Updates `.gitignore`** to ensure `.env` files are never tracked or pushed to Git remotes.
3. **Rewrites Python source code** using compiler-grade AST replacement, swapping literal strings with `os.getenv("VAR_NAME", "")`.
4. **Ensures `import os`** is injected cleanly at the top of the file without disturbing module docstrings or shebangs.
5. **Verifies syntax integrity** using `ast.parse` prior to writing changes to disk.

### 3. Local LLM-request proxy (`aegisgate serve`)

Launch the local reverse proxy to intercept and sanitize outgoing prompts in real time:

```bash
# Start proxy on localhost:8080 forwarding to OpenAI with deterministic masking
aegisgate serve --host 127.0.0.1 --port 8080 --upstream https://api.openai.com --mode mask
```

**Audit Headers Injected into Every Response:**
- `X-AegisGate-Action: MASKED` (or `PASSED` / `BLOCKED`)
- `X-AegisGate-Secrets-Count: 2`

### 4. Git Pre-Commit Gatekeeper (`aegisgate init-hook` & `check-diff`)

Prevent accidental commits of hardcoded keys to Git repositories:

```bash
# Install automated Git pre-commit hook into .git/hooks/pre-commit
aegisgate init-hook

# Manually verify currently staged git diff
aegisgate check-diff
```

---

## 🔌 Connecting OpenAI-compatible clients

Any tool or script that lets you set an OpenAI-compatible base URL can be pointed at the local proxy. (Tools that use other APIs, such as Anthropic's, are not covered.)

### In Cursor / VSCode AI Settings:
1. Open **Cursor Settings** -> **Models** -> **OpenAI API Key / Base URL**.
2. Set **OpenAI Base URL** to:
   ```text
   http://localhost:8080/v1
   ```
3. Set your API Key as usual (AegisGate preserves your credentials for upstream forwarding while stripping secrets embedded in code snippets and prompt bodies).

### In Python / OpenAI SDK Applications:
```python
from openai import OpenAI

# Drop-in replacement pointing to AegisGate local firewall
client = OpenAI(
    base_url="http://localhost:8080/v1",
    api_key="your-api-key"
)

# If this code snippet contains leaked credentials, AegisGate masks them before transit!
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[
        {"role": "user", "content": "Help me debug this AWS client: AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'"}
    ]
)
```

---

## 🛡️ Structural integrity check

A common flaw in naive regex scrubbing tools is that replacing text breaks string literals or creates malformed JSON, crashing downstream LLMs.

**After redacting, AegisGate re-checks the output:**
- After redaction, JSON payloads are verified with `json.loads`, and Python code snippets are verified with `ast.parse`.
- If a redaction operation would corrupt payload syntax or create invalid code, AegisGate triggers an `IntegrityCorruptionError` and returns a **hard BLOCK verdict** (HTTP 400 or Exit Code 1) rather than forwarding damaged data.

---

## ⚙️ Configuration Reference (`.aegisgate.yml`)

```yaml
# Minimum Shannon entropy (bits per character) to flag candidate secrets
entropy_threshold: 4.2

# Minimum token length to trigger Shannon entropy scanning
min_token_length: 16

# Security action mode: 'mask' (deterministic redaction) or 'block' (reject request/commit)
mode: "mask"

# Invariant: Strictly verify structural integrity (JSON/Python AST) post-redaction
enforce_integrity: true

# Regex patterns that should never trigger alerts
allowlist_patterns:
  - "^AIzaSy_MOCK_.*$"
  - "^sk-mock-.*$"
  - "^placeholder.*$"
  - "^example.*$"
  - "^localhost.*$"
  - "^0\\.0\\.0\\.0$"
  - "^127\\.0\\.0\\.1$"
  - "^\\[REDACTED_.*\\]$"
  - "^MOCK_TEST_KEY.*$"
  - "^FAKE_API_KEY.*$"

# Path globs exempt from pre-commit blocking
allowlist_paths:
  - "tests/*"
  - "test_*"
  - "*.lock"
  - "package-lock.json"
  - "*.md"

# OpenAI-compatible Proxy Server Configuration
proxy_upstream_url: "https://api.openai.com"
proxy_host: "127.0.0.1"
proxy_port: 8080
```

---

## 🧪 Tests

```bash
pip install -e . pytest
pytest
```

The tests cover pattern classification, entropy checks, AST scanning, redaction integrity, the pre-commit hook and the proxy.

---

## 📄 License

Licensed under the [Apache License 2.0](LICENSE).
