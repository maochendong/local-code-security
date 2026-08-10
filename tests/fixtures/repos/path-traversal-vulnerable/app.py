from pathlib import Path

DOCUMENT_ROOT = Path(__file__).parent / "documents"


def read_document(request: dict[str, object]) -> str:
    query = request["query"]
    assert isinstance(query, dict)
    name = str(query["name"])
    return (DOCUMENT_ROOT / name).read_text(encoding="utf-8")
