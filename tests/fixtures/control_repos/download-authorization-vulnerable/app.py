from flask import Flask, send_file

app = Flask(__name__)
FILES = {"report-7": "/srv/reports/report-7.pdf"}


@app.get("/downloads/<file_id>")
def download(file_id: str):
    return send_file(FILES[file_id])
