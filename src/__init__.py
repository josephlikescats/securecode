"""SecureCode.

Marks `src` as a real package so the project is importable after
`pip install`, not only when the working directory happens to be the
repository root. Every module in the codebase imports as `src.<package>`,
so `src` itself has to be the installed top-level package.
"""

__version__ = "0.1.0"
