"""Console package.

``create_console`` is exported lazily: ``ee`` modules legitimately import
``redteam_ai.console.pages`` for the shared page shell, and an eager
``app`` import here would pull ``app`` → ``ee.compliance`` while
``ee.compliance`` is still initializing, silently degrading the optional
ee routes. The lazy export breaks that cycle at the package boundary.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from redteam_ai.console.app import create_console

__all__ = ["create_console"]


def __getattr__(name: str) -> object:
    if name == "create_console":
        # Deferred import — circular-dependency reason documented above.
        from redteam_ai.console.app import create_console

        return create_console
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
