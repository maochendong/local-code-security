import subprocess


def generate_report(report_name: str) -> str:
    command = f"/usr/local/bin/generate-report --name {report_name}"
    result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
    return result.stdout
