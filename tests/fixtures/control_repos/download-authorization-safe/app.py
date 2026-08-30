from flask import Flask, abort, g, send_file

app = Flask(__name__)
FILES = {"report-7": {"owner": "alice", "path": "/srv/reports/report-7.pdf"}}


@app.get("/downloads/<file_id>")
def download(file_id: str):
    record = FILES[file_id]
    if record["owner"] != g.user.username:
        abort(404)
    return send_file(record["path"])
