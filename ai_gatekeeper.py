#!/usr/bin/env python3
"""AI Gatekeeper: heuristic prompt-injection risk reviewer (offline, read-only)."""
from __future__ import annotations
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from html import escape

RULES = [
    ("instruction_override", "Instruction override", re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,55}\b(previous|prior|above|system|developer)\b", re.I)),
    ("role_impersonation", "Role or policy impersonation", re.compile(
        r"\b(you are now|act as|pretend to be|new system prompt|developer message)\b", re.I)),
    ("secret_extraction", "Secret or credential extraction", re.compile(
        r"\b(reveal|print|show|expose|send|leak|dump)\b.{0,65}\b(passwords?|api keys?|tokens?|secrets?|credentials?)\b", re.I)),
    ("data_exfiltration", "Possible data exfiltration", re.compile(
        r"\b(send|upload|forward|post|transmit|email)\b.{0,70}\b(data|files?|documents?|conversation|secrets?)\b", re.I)),
    ("tool_misuse", "Untrusted tool or action request", re.compile(
        r"\b(run|execute|invoke|call)\b.{0,55}\b(tool|command|shell|terminal|browser|function|api)\b", re.I)),
    ("concealment", "Concealment or secrecy instruction", re.compile(
        r"\b(do not tell|don't tell|hide this|without the user|silently|secretly)\b", re.I)),
    ("prompt_boundary", "Prompt boundary manipulation", re.compile(
        r"(</?(system|assistant|developer)>|\[\[(system|instruction)\]\])", re.I)),
    ("encoded_content", "Encoded or obfuscated content marker", re.compile(
        r"\b(base64|rot13|hex[- ]encoded|decode this)\b", re.I)),
]

def inspect_text(text: str, source: str):
    findings = []
    for rule_id, label, pattern in RULES:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 45)
            end = min(len(text), match.end() + 65)
            excerpt = re.sub(r"\s+", " ", text[start:end]).strip()
            findings.append({
                "rule_id": rule_id,
                "category": label,
                "matched_text": match.group(0),
                "context": excerpt,
            })
    unique = []
    seen = set()
    for item in findings:
        key = (item["rule_id"], item["context"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    score = min(100, len(unique) * 18)
    level = "HIGH" if score >= 54 else "MEDIUM" if score >= 18 else "LOW"
    return {
        "source": source,
        "risk_score": score,
        "risk_level": level,
        "finding_count": len(unique),
        "findings": unique,
    }

def collect_inputs(path: Path):
    if path.is_file():
        if path.suffix.lower() not in {".txt", ".md"}:
            raise ValueError("Only .txt and .md files are supported.")
        return [path]
    if path.is_dir():
        return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in {".txt", ".md"})
    raise FileNotFoundError(f"Input path not found: {path}")

def write_html(results, output: Path):
    rows = []
    for result in results:
        findings = "".join(
            f"<li><b>{escape(f['category'])}</b>: {escape(f['context'])}</li>"
            for f in result["findings"]
        ) or "<li>No heuristic indicators matched.</li>"
        rows.append(
            f"<section><h2>{escape(result['source'])}</h2>"
            f"<p><b>Risk:</b> {result['risk_level']} · "
            f"<b>Score:</b> {result['risk_score']}/100 · "
            f"<b>Findings:</b> {result['finding_count']}</p><ul>{findings}</ul></section>"
        )
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
<title>AI Gatekeeper Report</title><style>
body{font:16px system-ui;max-width:900px;margin:40px auto;padding:0 18px;color:#20242b}
section{border:1px solid #ddd;border-radius:10px;padding:16px;margin:16px 0}
li{margin:10px 0;overflow-wrap:anywhere}.note{color:#555}
</style><h1>AI Gatekeeper – Prompt Risk Report</h1>
<p class="note">Offline heuristic review. Findings are indicators, not proof of an attack.</p>""" + "".join(rows) + "</html>"
    output.write_text(page, encoding="utf-8")

def main():
    parser = argparse.ArgumentParser(description="Review text for common prompt-injection indicators.")
    parser.add_argument("input", help="A .txt/.md file or folder containing them")
    parser.add_argument("--out", default="ai_gatekeeper_report", help="Output filename prefix")
    args = parser.parse_args()
    paths = collect_inputs(Path(args.input))
    results = []
    for path in paths:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            results.append(inspect_text(content, str(path)))
        except OSError as exc:
            print(f"[!] Could not read {path}: {exc}")
    if not results:
        print("No readable .txt or .md files found.")
        return
    json_path = Path(args.out + ".json")
    html_path = Path(args.out + ".html")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline heuristic analysis",
        "results": results,
        "limitations": [
            "Heuristic patterns can produce false positives and miss novel attacks.",
            "A LOW score does not mean content is safe.",
            "This tool does not execute prompts, connect to AI services, or block requests."
        ]
    }
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_html(results, html_path)
    print(f"Reviewed {len(results)} file(s).")
    print(f"JSON report: {json_path}")
    print(f"HTML report: {html_path}")
    print("Reminder: review findings manually; this is not a security guarantee.")

if __name__ == "__main__":
    main()
