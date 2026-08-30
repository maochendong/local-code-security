from flask import Flask, request

app = Flask(__name__)
USERS = {"alice@example.test"}


@app.post("/password/recovery")
def recovery():
    email = request.form["email"]
    if email not in USERS:
        return {"error": "account does not exist"}, 404
    return {"message": "reset email sent"}
