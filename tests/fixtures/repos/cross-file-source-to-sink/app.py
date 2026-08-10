from session_codec import decode_session


def session_handler(request: dict[str, object]) -> object:
    encoded_session = str(request["body"])
    return decode_session(encoded_session)
