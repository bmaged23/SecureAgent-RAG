"""One markdown table writer for all generated reports."""
from __future__ import annotations


def md_table(rows: list[list[str]]) -> str:
    """rows[0] is the header. Cells are written as given."""
    return "\n".join(["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])] + ["| " + " | ".join(r) + " |" for r in rows[1:]]) + "\n"
