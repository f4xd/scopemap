"""Exceptions shared across modules."""

from __future__ import annotations


class OutOfScopeError(Exception):
    """Something tried to reach a host the scope file does not allow.

    Raised by the last-line checks in the HTTP transport and the DNS resolver.
    Reaching it means an earlier check was skipped, so it is a bug to be fixed
    and never an error to be retried.
    """

    def __init__(self, target: str) -> None:
        self.target = target
        super().__init__(f"refusing to contact {target!r}: not in scope")


class UsageError(Exception):
    """The command line asked for something the tool cannot or will not do."""
