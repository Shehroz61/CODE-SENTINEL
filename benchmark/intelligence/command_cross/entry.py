"""Static fixture for an argument crossing a local module import."""

from .worker import print_label


def route():
    print_label(input())
