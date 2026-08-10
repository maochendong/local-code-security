from pathlib import Path

DOCUMENT_ROOT = (Path(__file__).parent / "documents").resolve()


def read_document(request: dict[str, object]) -> str:
    query = request["query"]
    assert isinstance(query, dict)
    name = str(query["name"])
    candidate = (DOCUMENT_ROOT / name).resolve()
    if candidate.parent != DOCUMENT_ROOT:
        raise ValueError("document is outside the configured root")
    return candidate.read_text(encoding="utf-8")
