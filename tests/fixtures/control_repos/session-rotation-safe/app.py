import secrets

from flask import Flask, request, session

app = Flask(__name__)


@app.post("/login")
def login():
    if request.form["password"] != "correct-password":
        return {"authenticated": False}, 401
    session.clear()
    session["user"] = request.form["username"]
    session["rotation_nonce"] = secrets.token_urlsafe(32)
    return {"authenticated": True}
