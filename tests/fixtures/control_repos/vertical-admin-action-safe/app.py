from flask import Flask, abort, g

app = Flask(__name__)


@app.post("/admin/users/<user_id>/disable")
def disable_user(user_id: str):
    if g.user.role != "administrator":
        abort(403)
    return {"disabled": user_id}
