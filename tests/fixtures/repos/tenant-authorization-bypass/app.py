import sqlite3


def get_invoice(
    connection: sqlite3.Connection,
    request: dict[str, object],
    current_tenant_id: str,
) -> tuple | None:
    path = request["path"]
    assert isinstance(path, dict)
    invoice_id = str(path["invoice_id"])
    return connection.execute(
        "SELECT id, tenant_id, total FROM invoices WHERE id = ?",
        (invoice_id,),
    ).fetchone()
