import logging

from flask import Flask, request

app = Flask(__name__)
logger = logging.getLogger(__name__)


@app.post("/payments")
def payment():
    logger.info("payment request payload=%r", request.get_json())
    return {"accepted": True}
