from flask import Flask, jsonify

app = Flask(__name__)
INVOICES = {"inv-1": {"owner": "alice", "amount": 42}}


@app.get("/invoices/<invoice_id>")
def invoice(invoice_id: str):
    return jsonify(INVOICES[invoice_id])
