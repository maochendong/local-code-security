import sqlite3


def find_account(connection: sqlite3.Connection, request: dict[str, object]) -> tuple | None:
    form = request["form"]
    assert isinstance(form, dict)
    username = str(form["username"])
    query = f"SELECT id, username FROM accounts WHERE username = '{username}'"
    return connection.execute(query).fetchone()
