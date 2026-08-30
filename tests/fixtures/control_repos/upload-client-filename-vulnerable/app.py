from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
UPLOAD_ROOT = Path("/srv/uploads")


@app.post("/upload")
def upload():
    incoming = request.files["document"]
    incoming.save(UPLOAD_ROOT / incoming.filename)
    return {"stored": incoming.filename}
