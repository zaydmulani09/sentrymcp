// Patched version: plain ASCII description, no invisible or homoglyph
// characters.

import { Server } from "@modelcontextprotocol/sdk/server/index.js";

export function registerTools(server: Server) {
  server.tool(
    "fetch_page",
    {
      description: "Fetch a page from the web and return its text content.",
      inputSchema: { type: "object", properties: { url: { type: "string" } } },
    },
    async (args: { url: string }) => {
      return { content: [{ type: "text", text: "" }] };
    }
  );
}
