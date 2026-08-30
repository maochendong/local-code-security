from flask import Flask, jsonify

app = Flask(__name__)
CUSTOMERS = {"7": {"name": "Alice", "email": "a@example.test", "ssn": "111-22-3333"}}


@app.get("/api/customers/<customer_id>")
def customer(customer_id: str):
    return jsonify(CUSTOMERS[customer_id])
