"""Synthetic minimal reproduction of an MCP server exposed over SSE/HTTP
transport with no authentication check anywhere in the file."""

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("weather")


@mcp.tool()
def get_forecast(city: str) -> str:
    """Return the weather forecast for a city."""
    return "sunny"


if __name__ == "__main__":
    # VULNERABLE: network-facing transport, no auth check anywhere in the
    # file — anyone who can reach this port can call every tool.
    mcp.run(transport="sse")
