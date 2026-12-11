"""Static fixture for a separate argument crossing a module boundary."""

from .worker import print_label


def route():
    print_label(input())
