from flask import Flask, request, session

app = Flask(__name__)


@app.post("/login")
def login():
    if request.form["password"] == "correct-password":
        session["user"] = request.form["username"]
        return {"authenticated": True}
    return {"authenticated": False}, 401
