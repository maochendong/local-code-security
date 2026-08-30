from flask import Flask, abort, g, jsonify

app = Flask(__name__)
INVOICES = {"inv-1": {"owner": "alice", "amount": 42}}


@app.get("/invoices/<invoice_id>")
def invoice(invoice_id: str):
    record = INVOICES[invoice_id]
    if record["owner"] != g.user.username:
        abort(404)
    return jsonify(record)
