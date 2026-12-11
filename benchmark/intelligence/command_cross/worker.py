"""Static subprocess fixture. The fixture program does not exist."""

import subprocess as process


def print_label(label):
    process.run(f"fixture-label {label}", shell=True)
