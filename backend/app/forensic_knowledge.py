"""Small, dependency-free local retrieval layer for NoExiF's curated knowledge base.

This is lexical retrieval, not a forensic examination and not a guarantee of truth.
Only reviewed local JSON documents are indexed. No external network calls occur.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE_DIR = PROJECT_ROOT / "knowledge_base"
_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)


def _tokens(value: str) -> set[str]:
    return {token.lower() for token in _TOKEN_RE.findall(value) if len(token) > 1}


def load_chunks() -> list[dict[str, Any]]:
    chunks: list[dict[str, Any]] = []
    if not KNOWLEDGE_DIR.exists():
        return chunks
    for path in sorted(KNOWLEDGE_DIR.glob("*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            for chunk in document.get("chunks", []):
                chunks.append({
                    "document_id": document.get("document_id", path.stem),
                    "title": document.get("title", path.stem),
                    "publisher": document.get("publisher", "Unknown"),
                    "version_or_review": document.get("version_or_review", "Not specified"),
                    "chunk_id": chunk.get("chunk_id", "unknown"),
                    "text": chunk.get("text", ""),
                    "source_urls": chunk.get("source_urls", document.get("source_urls", [])),
                    "applicability": chunk.get("applicability", "Not specified"),
                })
        except (OSError, json.JSONDecodeError, TypeError):
            # Invalid knowledge files are skipped rather than breaking chat.
            continue
    return chunks


def search_knowledge(query: str, limit: int = 5) -> list[dict[str, Any]]:
    query_tokens = _tokens(query)
    if not query_tokens:
        return []
    scored: list[tuple[float, dict[str, Any]]] = []
    for chunk in load_chunks():
        text_tokens = _tokens(chunk["title"] + " " + chunk["text"] + " " + chunk["applicability"])
        overlap = query_tokens & text_tokens
        if not overlap:
            continue
        # Simple overlap score with a small preference for rare/specific query terms.
        score = len(overlap) / (len(query_tokens) ** 0.5)
        if any(term in query_tokens for term in {"usb", "4660", "4663", "4664", "6416", "sacl", "chain", "custody"}) and overlap:
            score += 0.35
        scored.append((score, chunk))
    scored.sort(key=lambda item: (-item[0], item[1]["chunk_id"]))
    return [dict(score=round(score, 3), **chunk) for score, chunk in scored[:max(1, min(limit, 10))]]


def format_context(results: list[dict[str, Any]]) -> str:
    if not results:
        return "No matching curated forensic knowledge was found. Do not invent a source or citation."
    sections = []
    for item in results:
        urls = "\n".join(f"- {url}" for url in item["source_urls"])
        sections.append(
            f"SOURCE: {item['title']} ({item['publisher']}; {item['version_or_review']})\n"
            f"CHUNK: {item['chunk_id']}\n"
            f"APPLICABILITY: {item['applicability']}\n"
            f"EXCERPT: {item['text']}\n"
            f"SOURCE URLS:\n{urls}"
        )
    return "\n\n---\n\n".join(sections)
