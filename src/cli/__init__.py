"""The `securecode` command line. This is the primary interface.

Deliberately importing nothing: ``python -m src.cli.main`` warns when the
package has already imported the module it is about to run, and the console
entry point names ``src.cli.main:main`` directly.
"""
