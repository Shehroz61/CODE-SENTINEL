"""Static fixture for a fixed program and shell-free argument list."""

import subprocess


def print_label(label):
    subprocess.run(["fixture-label", "--", label], shell=False)
