export interface AgentRelease {
  version: string;
  tag: string;
  legacy: boolean;
}
export function validateAgentRelease(value: unknown): AgentRelease | null;
