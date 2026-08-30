import logging

from flask import Flask, g

app = Flask(__name__)
logger = logging.getLogger(__name__)


@app.post("/payments")
def payment():
    logger.info("payment accepted", extra={"request_id": g.request_id})
    return {"accepted": True}
