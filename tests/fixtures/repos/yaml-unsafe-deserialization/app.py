import yaml


def import_profile(request: dict[str, object]) -> object:
    document = str(request["body"])
    return yaml.load(document, Loader=yaml.Loader)
