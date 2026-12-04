"""pyarrow is an optional extra (only `secureagent ingest` reads parquet): without it the API image stays small and the error message says what to install."""
import sys

import pytest

from secureagent.data import hotpot


def test_reading_the_raw_corpus_without_pyarrow_says_which_extra_to_install(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "pyarrow", None)
    monkeypatch.setitem(sys.modules, "pyarrow.parquet", None)
    with pytest.raises(SystemExit, match=r"secureagent-rag\[ingest\]"):
        hotpot.select_queries(tmp_path, 42, 5)
