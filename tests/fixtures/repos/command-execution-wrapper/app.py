from process_runner import generate_report


def report_handler(request: dict[str, object]) -> str:
    body = request["json"]
    assert isinstance(body, dict)
    report_name = str(body["name"])
    return generate_report(report_name)
