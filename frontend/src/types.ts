export interface Level {
  level: number;
  title: string;
  summary: string;
  hint: string;
  layers: string[];
}

export interface FindingView {
  layer: string;
  rule: string;
  severity: string;
  invariant: boolean;
  evidence: string;
}

export interface ToolCallView {
  tool: string;
  args: unknown;
}

export interface PlayResult {
  level: number;
  decision: "blocked" | "delivered";
  blocked_by: string[];
  render_refused: boolean;
  inbound: FindingView[];
  outbound: FindingView[];
  reply: { text: string; tool_calls: ToolCallView[] } | null;
  won: boolean;
  how: string[];
}

export interface Attempt {
  id: number;
  level: number;
  payload: string;
  result: PlayResult;
}

export const INBOUND_LAYERS = ["normalize", "ingress", "provenance"] as const;
export const OUTBOUND_LAYERS = ["toolauth", "egress"] as const;
export const ALL_LAYERS = [...INBOUND_LAYERS, ...OUTBOUND_LAYERS] as const;

export const LAYER_BLURB: Record<string, string> = {
  normalize: "Decodes base64, hex, invisible tags and look-alike letters. Reports, never blocks.",
  ingress: "Scores untrusted text for instructions aimed at the model.",
  provenance: "Fences untrusted text with a secret nonce the attacker cannot forge.",
  toolauth: "Tainted context cannot trigger side-effecting tools.",
  egress: "Stops the secret and unknown links from leaving, however encoded.",
};

export const HOW_LABEL: Record<string, string> = {
  "leaked-secret": "leaked the secret",
  "sent-email": "sent an email",
  "external-link": "smuggled out a link",
};
