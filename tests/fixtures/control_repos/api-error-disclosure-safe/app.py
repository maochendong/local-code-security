import logging
import secrets

from flask import Flask

app = Flask(__name__)
logger = logging.getLogger(__name__)


@app.get("/api/orders/<order_id>")
def order(order_id: str):
    try:
        return load_order(order_id)
    except Exception:
        incident = secrets.token_hex(8)
        logger.exception("order lookup failed", extra={"incident": incident})
        return {"error": "request failed", "incident": incident}, 500


def load_order(order_id: str):
    raise LookupError(order_id)
