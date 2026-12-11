"""Static fixture for a fixed program with a separate data argument."""

from subprocess import run


def print_label():
    label = input()
    argv = ["fixture-label", "--", label]
    run(argv, shell=False)
