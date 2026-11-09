import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ToolTier } from '../config.js';
import type { WebrootCredentials } from '../types.js';

export type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export type ToolArgs = Record<string, unknown>;

export interface ToolDef {
  tier: ToolTier;
  tool: Tool;
  /** True only for the unauthenticated health ping: the dispatcher resolves no credentials for it. */
  public?: boolean;
  /**
   * Receives only the arguments declared in `tool.inputSchema.properties`,
   * and validated credentials unless `public`. Returns a JSON-serializable
   * value; output is redacted and truncated by the dispatcher.
   */
  handler: (args: ToolArgs, creds: WebrootCredentials | undefined) => Promise<unknown>;
}
