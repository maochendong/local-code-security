import secrets
from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
UPLOAD_ROOT = Path("/srv/uploads")
ALLOWED_SUFFIXES = {".pdf", ".png"}


@app.post("/upload")
def upload():
    incoming = request.files["document"]
    suffix = Path(incoming.filename or "").suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        abort(415)
    stored_name = f"{secrets.token_hex(16)}{suffix}"
    incoming.save(UPLOAD_ROOT / stored_name)
    return {"stored": stored_name}
