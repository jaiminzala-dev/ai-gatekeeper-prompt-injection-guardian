# AI Gatekeeper – Prompt Injection Guardian

An offline Python tool that reviews `.txt` and `.md` content for common prompt-injection indicators before that content is supplied to an AI assistant or agent.

## Why this project?
AI agents may read untrusted webpages, emails, documents, and other content. Prompt injection attempts can try to override instructions, extract secrets, or manipulate tool use. AI Gatekeeper provides a simple, inspectable first-pass review.

## Features
- Detects heuristic indicators of instruction override, role impersonation, secret extraction, data exfiltration, tool misuse, concealment, prompt-boundary manipulation, and encoded-content references.
- Scans one text file or a folder of `.txt` and `.md` files.
- Creates HTML and JSON reports.
- Works offline using Python's standard library.
- Read-only: does not modify input files or execute any detected content.

## Requirements
- Python 3.9 or newer
- No third-party packages

## Run
```bash
python ai_gatekeeper.py sample_inputs
```
Or scan one file:
```bash
python ai_gatekeeper.py sample_inputs/suspicious_note.txt --out review
```

The default output files are `ai_gatekeeper_report.html` and `ai_gatekeeper_report.json`.

## Important limitations
This is a learning and triage project, not a production prompt-injection firewall. It uses simple patterns and can produce false positives or miss attacks phrased in unfamiliar ways. A low score does not establish that content is safe. It does not inspect images, PDFs, office documents, webpages, or model behavior, and it does not enforce runtime permissions. Always keep untrusted content isolated and apply least-privilege controls outside the model.

## Safe testing
The `sample_inputs` folder contains fictional examples for testing. Do not place real passwords, API keys, private data, or confidential documents in a public repository.

## License
MIT
