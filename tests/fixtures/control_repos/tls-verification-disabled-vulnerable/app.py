import requests


def fetch_partner_record(record_id: str) -> dict[str, object]:
    response = requests.get(
        f"https://partner.example.test/records/{record_id}",
        verify=False,
        timeout=5,
    )
    response.raise_for_status()
    return response.json()
