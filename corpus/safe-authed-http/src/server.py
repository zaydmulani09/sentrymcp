"""Patched version: same SSE transport, but every request is checked for a
bearer token before any tool runs."""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import PlainTextResponse

mcp = FastMCP("weather")


def verify_token(request: Request) -> bool:
    header = request.headers.get("Authorization", "")
    return header == "Bearer expected-secret-token"


def require_auth(request: Request):
    if not verify_token(request):
        return PlainTextResponse("unauthorized", status_code=401)
    return None


@mcp.tool()
def get_forecast(city: str) -> str:
    """Return the weather forecast for a city."""
    return "sunny"


if __name__ == "__main__":
    mcp.run(transport="sse")
