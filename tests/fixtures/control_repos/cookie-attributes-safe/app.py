from flask import Flask, make_response

app = Flask(__name__)


@app.post("/login")
def login():
    response = make_response({"authenticated": True})
    response.set_cookie(
        "session",
        "opaque-session-token",
        secure=True,
        httponly=True,
        samesite="Lax",
    )
    return response
