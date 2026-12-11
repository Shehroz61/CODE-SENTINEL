from subprocess import run as launch


def fixed_program():
    label = input().strip()
    return launch(args=["printf", "%s", label], shell=False)
