from flask import Flask, g, request

app = Flask(__name__)


@app.post("/transfer")
def transfer():
    amount = int(request.form["amount"])
    return {"account": g.user.account_id, "transferred": amount}
