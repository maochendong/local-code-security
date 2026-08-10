import hashlib


def register_account(database: object, request: dict[str, object]) -> None:
    password = str(request["password"])
    password_digest = hashlib.md5(password.encode()).hexdigest()
    database.store_password(password_digest)
