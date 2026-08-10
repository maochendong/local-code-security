import base64
import pickle


def decode_session(encoded_session: str) -> object:
    serialized = base64.b64decode(encoded_session)
    return pickle.loads(serialized)
