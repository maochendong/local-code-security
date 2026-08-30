from flask import Flask, request

app = Flask(__name__)
USERS = {"alice@example.test"}


@app.post("/password/recovery")
def recovery():
    email = request.form["email"]
    if email in USERS:
        queue_reset_email(email)
    return {"message": "If the account exists, recovery instructions will be sent"}


def queue_reset_email(email: str) -> None:
    del email
