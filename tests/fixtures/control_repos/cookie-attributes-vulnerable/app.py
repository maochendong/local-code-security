from flask import Flask, make_response

app = Flask(__name__)


@app.post("/login")
def login():
    response = make_response({"authenticated": True})
    response.set_cookie("session", "opaque-session-token")
    return response
