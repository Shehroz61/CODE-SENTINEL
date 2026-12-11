import subprocess as process


def dynamic_program():
    program = input().strip()
    return process.run([program, "--version"])
