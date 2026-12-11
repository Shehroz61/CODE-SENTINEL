"""Static subprocess fixture. No entry point invokes this function."""

from subprocess import run


def print_label():
    label = input()
    run(f"fixture-label {label}", shell=True)
