"""Word-window chunking (approximates tokens by whitespace words)."""
from __future__ import annotations


def chunk_text(text: str, target: int = 400, overlap: int = 50) -> list[str]:
    """Split text into ~target-word chunks with `overlap` words shared between neighbours.

    Texts of at most `target` words are returned unchanged (native passages preserved).
    """
    if target <= overlap:
        raise ValueError("target must exceed overlap")
    words = text.split()
    if len(words) <= target:
        return [text]
    step = target - overlap
    chunks = []
    for start in range(0, len(words), step):
        chunks.append(" ".join(words[start:start + target]))
        if start + target >= len(words):
            break
    return chunks
