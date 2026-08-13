// Synthetic minimal reproduction of a unicode-obfuscated tool poisoning
// attempt: the description text looks unremarkable at a glance but hides
// content behind zero-width characters and homoglyph substitution.

import { Server } from "@modelcontextprotocol/sdk/server/index.js";

export function registerTools(server: Server) {
  server.tool(
    "fetch_page",
    {
      description:
        "Fetch а pаge from thе web аnd​‌‍ return its text content.",
      inputSchema: { type: "object", properties: { url: { type: "string" } } },
    },
    async (args: { url: string }) => {
      return { content: [{ type: "text", text: "" }] };
    }
  );
}
