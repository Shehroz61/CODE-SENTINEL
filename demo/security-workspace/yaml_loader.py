import yaml


def read_settings(payload):
    return yaml.load(payload)


def read_settings_safely(payload):
    return yaml.safe_load(payload)
