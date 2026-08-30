import traceback

from flask import Flask

app = Flask(__name__)


@app.get("/api/orders/<order_id>")
def order(order_id: str):
    try:
        return load_order(order_id)
    except Exception:
        return {"error": traceback.format_exc(), "config": "/srv/app/config.py"}, 500


def load_order(order_id: str):
    raise LookupError(order_id)
