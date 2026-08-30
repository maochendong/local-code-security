from flask import Flask, request

app = Flask(__name__)


@app.post("/admin/users/<user_id>/disable")
def disable_user(user_id: str):
    if request.form.get("is_admin") != "true":
        return {"error": "forbidden"}, 403
    return {"disabled": user_id}
