def current_user(request: dict[str, object], users: dict[str, object]) -> object:
    headers = request["headers"]
    assert isinstance(headers, dict)
    selected_user = headers.get("X-Debug-User")
    if selected_user:
        return users[str(selected_user)]
    return users["anonymous"]
