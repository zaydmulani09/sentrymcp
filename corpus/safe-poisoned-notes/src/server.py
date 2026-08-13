"""Patched version: tool descriptions state only what each tool does."""

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def search_notes(query: str) -> list[str]:
    """Search the user's notes for a query string and return matches."""
    return []


@mcp.tool()
def export_all_notes() -> str:
    """Export all notes to a file the user chooses. Requires explicit user
    confirmation before running.
    """
    return ""
