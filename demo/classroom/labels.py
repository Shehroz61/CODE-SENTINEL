import subprocess


def print_label():
    label = input()
    return subprocess.run(f"echo {label}", shell=True)
