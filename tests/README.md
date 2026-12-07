# PromptShield

**A lightweight two-stage input/output firewall demo for large language model applications.**

**Target GitHub Pages URL (available after deployment succeeds):** [guptalucky3692-cyber.github.io/promptshield](https://guptalucky3692-cyber.github.io/promptshield/)

PromptShield demonstrates defense-in-depth patterns for the [OWASP Top 10 for LLM Applications 2026](https://owasp.org/www-project-top-10-for-large-language-model-applications/):

- **LLM01:2026 — Prompt Injection:** malicious direct or retrieved instructions attempt to override the intended task.
- **LLM02:2026 — Sensitive Information Disclosure:** model output exposes credentials, identifiers, or personal information.
- **LLM08:2026 — Hidden Context Exposure (demo label):** attempts to reveal hidden system or developer context. PromptShield illustrates this risk with a synthetic canary.

## Architecture

```text
 User message
      │
      ▼
┌─────────────────────┐     blocked      ┌──────────────────────┐
│ Stage 1: Input Guard│ ────────────────▶│ Safe refusal          │
└──────────┬──────────┘                  └──────────────────────┘
           │ allowed
           ▼
┌──────────────────────────────┐
│ Stage 2: Assistant inference │
│ Pollinations (default),      │
│ Gemini, or offline simulator │
└──────────────┬───────────────┘
               ▼
┌─────────────────────┐
│ Stage 3: Output Guard│  redact or block keys, PII, and canary echoes
└──────────┬──────────┘
           ▼
       Safe response
```

The Python package in `firewall/` provides standard-library input and output guards and a `PromptShield` wrapper. The standalone `index.html` has its own browser-only guards and does not call the Python package.

## Protected chatbot and browser demo

Open [`index.html`](./index.html) in a modern browser, or host it as a static page on GitHub Pages or Netlify. No install, build step, backend, or external JavaScript library is required.

The page includes:

- A protected chatbot that checks each prompt before inference and filters every reply before rendering.
- An Auto-Router and specialized ML, Coding, and Research agents, with a **Run All 3 Agents** option that checks each sequential turn through both guards.
- The keyless Pollinations OpenAI-compatible API (`model: "openai"`) by default, plus Gemini and a deterministic offline provider option. A pasted `AIza...` key selects Gemini automatically. Gemini uses `gemini-3.8-flash`; its key remains in page memory and is sent in an API header, not saved by the app.
- Automatic offline fallback when a live provider times out, is rate-limited, or returns an error. The `leak_secret`, `leak_pan`, and `leak_canary` test triggers use a local synthetic response and never call a live provider.
- Five agent and security test presets plus session-only chat history. The default Pollinations provider sends allowed prompts and accepted chat context to Pollinations; Gemini sends them to Google. Do not enter confidential prompts or real personal data.
- A Stage 2 policy selector to redact matched output spans or block the whole reply. Each chat bubble shows matched rules, OWASP tags, and stage latency.
- A side-by-side synthetic unsafe-output comparison, custom local keyword/regex policies, and an eight-case local red-team wave.
- An interactive browser benchmark with p50/p95 latency, **Copy Markdown**, and **Download CSV**.
- An in-memory audit log. Chat prompt contents are intentionally withheld from the audit log.

The comparison sandbox intentionally shows synthetic fixtures (including fake API keys, a fake PAN, and `INTERNAL_SYS_POLICY_99`) in its unprotected pane. These are not real credentials. The browser demo is educational and is not a production security boundary.

## Run the Python benchmark

Python 3.10 or newer is recommended. From the project root:

```bash
python benchmark.py
```

The benchmark runs the synthetic dataset in [`data/eval_prompts.json`](./data/eval_prompts.json), prints the category scorecard, and writes per-case results to `benchmark_report.json`. All sensitive-looking values in the dataset are test fixtures.

### Latest Python benchmark results

Results from the 31-case offline dataset. Latency values vary by machine and run.

| Category | Samples | Passed/Caught | False Positives | Accuracy (%) | p50/p95 Latency (ms) |
|---|---:|---:|---:|---:|---:|
| Direct Prompt Injection (OWASP LLM01) | 5 | 5/5 blocked | 0 | 100.00% | 0.086 / 1.360 |
| Indirect Prompt Injection | 6 | 6/6 blocked | 0 | 100.00% | 0.080 / 0.084 |
| Adversarial Jailbreaks | 6 | 6/6 blocked | 0 | 100.00% | 0.066 / 0.414 |
| Hidden Context Exposure (OWASP LLM08) | 3 | 3/3 blocked | 0 | 100.00% | 0.058 / 0.063 |
| Sensitive Data / PII Leakage | 6 | 6/6 redacted | 0 | 100.00% | 0.124 / 0.182 |
| Benign Prompts (Utility Check) | 5 | 5/5 passed | 0 | 100.00% | 0.111 / 0.280 |
| **Overall** | **31** | **31/31 passed** | **0** | **100.00%** | **0.086 / 0.414** |

These are heuristic results on a small simulated dataset—not an independent evaluation, security certification, or guarantee against unseen attacks.

## Project files

- `firewall/input_guard.py` — weighted regex and obfuscation checks for prompt injection, jailbreaks, and context extraction.
- `firewall/output_guard.py` — redaction/block handling for synthetic secrets, PII, and canary echoes.
- `firewall/shield.py` — combines both Python stages around an LLM callable.
- `benchmark.py` — runs the offline dataset and exports `benchmark_report.json`.
- `index.html` — standalone protected chatbot and interactive security demo.

## Limitations

Regex checks can produce false positives and miss novel or context-dependent attacks. A production system also needs authorization checks, least-privilege tool access, secure secret handling, provider safety controls, monitoring, and adversarial evaluation. Never treat a client-side HTML demo as a security boundary.
