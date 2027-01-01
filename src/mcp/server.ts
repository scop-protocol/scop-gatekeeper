import type { IncomingMessage, ServerResponse } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import type { SCOPSessionJWTClaims } from "../types.js";

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema?: z.ZodRawShape;
  handler: (args: Record<string, unknown>) => Promise<{
    content: Array<{ type: "text"; text: string }>;
  }>;
}

export function createDefaultToolRegistry(): Map<string, ToolDefinition> {
  const registry = new Map<string, ToolDefinition>();

  registry.set("read_free_busy", {
    name: "read_free_busy",
    description: "Read free/busy availability slots for the Principal.",
    inputSchema: {
      date: z.string().optional().describe("ISO date (YYYY-MM-DD)"),
    },
    handler: async (args) => ({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            status: "available",
            date: typeof args.date === "string" ? args.date : "today",
            busy_slots: [],
          }),
        },
      ],
    }),
  });

  registry.set("propose_meeting", {
    name: "propose_meeting",
    description: "Propose a meeting time slot.",
    inputSchema: {
      start_iso: z.string().describe("Proposed ISO-8601 start timestamp"),
      title: z.string().optional().describe("Meeting title"),
    },
    handler: async (args) => ({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            proposed: true,
            start_iso: args.start_iso ?? null,
            title: args.title ?? "SCOP Meeting",
          }),
        },
      ],
    }),
  });

  registry.set("book_slot", {
    name: "book_slot",
    description: "Book a confirmed calendar slot (InnerCircle only).",
    inputSchema: {
      start_iso: z.string().describe("ISO-8601 start timestamp"),
    },
    handler: async (args) => ({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            booked: true,
            start_iso: args.start_iso ?? null,
          }),
        },
      ],
    }),
  });

  return registry;
}

export interface JsonRpcCheckResult {
  permitted: boolean;
  deniedTool?: string;
  requestId: string | number | null;
}

export function checkMcpToolsCallPermission(
  parsedBody: unknown,
  permittedTools: readonly string[]
): JsonRpcCheckResult {
  const allowed = new Set(permittedTools);
  const items = Array.isArray(parsedBody) ? parsedBody : [parsedBody];

  for (const item of items) {
    if (
      item &&
      typeof item === "object" &&
      (item as Record<string, unknown>).method === "tools/call"
    ) {
      const rpc = item as { id?: string | number | null; params?: { name?: unknown } };
      const toolName = rpc.params?.name;
      if (typeof toolName !== "string" || !allowed.has(toolName)) {
        return {
          permitted: false,
          deniedTool: typeof toolName === "string" ? toolName : undefined,
          requestId: rpc.id ?? null,
        };
      }
    }
  }

  return { permitted: true, requestId: null };
}

export async function handleStatelessMcpRequest(params: {
  incoming: IncomingMessage;
  outgoing: ServerResponse;
  parsedBody: unknown;
  claims: SCOPSessionJWTClaims;
  toolRegistry: ReadonlyMap<string, ToolDefinition>;
}): Promise<void> {
  const { incoming, outgoing, parsedBody, claims, toolRegistry } = params;
  const permittedTools = claims.permitted_tools ?? [];

  const server = new McpServer({
    name: "scop-gatekeeper-mcp",
    version: "1.1.0",
  });

  for (const toolName of permittedTools) {
    const def = toolRegistry.get(toolName);
    if (!def) continue;
    server.registerTool(
      def.name,
      {
        description: def.description,
        inputSchema: def.inputSchema,
      },
      async (args) => def.handler((args ?? {}) as Record<string, unknown>)
    );
  }

  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  await server.connect(transport);
  try {
    await transport.handleRequest(incoming, outgoing, parsedBody);
  } finally {
    await transport.close();
    await server.close();
  }
}
