"""Synthetic minimal reproduction of an eval-injection sink in an MCP tool
handler: a tool-call argument is fed directly into eval()."""


def handle_calculate(arguments: dict):
    # VULNERABLE: arbitrary Python code execution via tool-call input.
    expression = arguments["expression"]
    return eval(arguments["expression"])


def handle_run_snippet(arguments: dict):
    # VULNERABLE: exec() on tool-call input.
    exec(arguments["code"])
