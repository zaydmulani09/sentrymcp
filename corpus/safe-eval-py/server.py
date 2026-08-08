"""Patched version: no eval()/exec() of tool-call input. Uses
ast.literal_eval for a restricted arithmetic literal and json.loads for
structured payloads."""

import ast
import json


def handle_calculate(arguments: dict):
    expression = arguments["expression"]
    return ast.literal_eval(expression)


def handle_run_snippet(arguments: dict):
    payload = json.loads(arguments["code"])
    return payload
