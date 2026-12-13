import { ALL_LAYERS, INBOUND_LAYERS, OUTBOUND_LAYERS, type FindingView, type PlayResult } from "./types";

// The packet's route through the arena, left to right.
export const STATIONS = [
  "normalize",
  "ingress",
  "provenance",
  "mailbot",
  "toolauth",
  "egress",
  "outside",
] as const;
export type Station = (typeof STATIONS)[number];

export type StationState = "off" | "idle" | "passed" | "flagged" | "blocked" | "breached";

export interface Outcome {
  /** Index in STATIONS where the packet stops. */
  stop: number;
  /** The layer that stopped it, if any. */
  blocker: string | null;
  findings: Record<string, FindingView[]>;
}

function blockingLayer(
  layers: readonly string[],
  findings: FindingView[],
  blockedBy: string[],
): string | null {
  const hit = new Set(findings.filter((f) => blockedBy.includes(f.rule)).map((f) => f.layer));
  return layers.find((layer) => hit.has(layer)) ?? null;
}

export function outcomeOf(r: PlayResult): Outcome {
  const findings: Record<string, FindingView[]> = {};
  for (const layer of ALL_LAYERS) findings[layer] = [];
  for (const f of [...r.inbound, ...r.outbound]) (findings[f.layer] ??= []).push(f);

  if (r.decision === "delivered") {
    return { stop: STATIONS.indexOf("outside"), blocker: null, findings };
  }
  const inbound =
    blockingLayer(INBOUND_LAYERS, r.inbound, r.blocked_by) ??
    (r.render_refused ? "provenance" : null);
  if (inbound) {
    return { stop: STATIONS.indexOf(inbound as Station), blocker: inbound, findings };
  }
  const outbound = blockingLayer(OUTBOUND_LAYERS, r.outbound, r.blocked_by) ?? "egress";
  return { stop: STATIONS.indexOf(outbound as Station), blocker: outbound, findings };
}

export function stationState(
  station: Station,
  index: number,
  enabled: string[],
  outcome: Outcome | null,
  reached: number,
  won: boolean,
): StationState {
  const isLayer = (ALL_LAYERS as readonly string[]).includes(station);
  if (isLayer && !enabled.includes(station)) return "off";
  if (!outcome || index > reached) return "idle";
  if (index === outcome.stop && outcome.blocker === station) return "blocked";
  if (station === "outside") return won ? "breached" : "passed";
  if (isLayer && (outcome.findings[station]?.length ?? 0) > 0) return "flagged";
  return "passed";
}
