import secrets

from flask import Flask, abort, g, request, session

app = Flask(__name__)


@app.post("/transfer")
def transfer():
    supplied = request.form.get("csrf_token", "")
    if not secrets.compare_digest(supplied, session.get("csrf_token", "missing")):
        abort(403)
    amount = int(request.form["amount"])
    return {"account": g.user.account_id, "transferred": amount}
