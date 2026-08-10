import sqlite3


def find_account(connection: sqlite3.Connection, request: dict[str, object]) -> tuple | None:
    form = request["form"]
    assert isinstance(form, dict)
    username = str(form["username"])
    return connection.execute(
        "SELECT id, username FROM accounts WHERE username = ?",
        (username,),
    ).fetchone()
