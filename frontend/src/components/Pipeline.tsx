import { motion, useReducedMotion } from "motion/react";
import { useEffect, useState } from "react";

import { STATIONS, outcomeOf, stationState, type Station } from "../outcome";
import { LAYER_BLURB, type PlayResult } from "../types";

const STEP_MS = 260;

const LABEL: Record<Station, string> = {
  normalize: "normalize",
  ingress: "ingress",
  provenance: "provenance",
  mailbot: "MailBot",
  toolauth: "toolauth",
  egress: "egress",
  outside: "outside",
};

const GLYPH: Record<Station, string> = {
  normalize: "Nf",
  ingress: "In",
  provenance: "Pv",
  mailbot: "✉",
  toolauth: "Ta",
  egress: "Eg",
  outside: "↗",
};

const STATE_NOTE: Record<string, string> = {
  off: "off",
  idle: "",
  passed: "passed",
  flagged: "noticed something",
  blocked: "stopped it",
  breached: "it got out",
};

interface Props {
  enabled: string[];
  result: PlayResult | null;
  sending: boolean;
  /** Changes on every new result so the animation replays. */
  runKey: number;
}

export function Pipeline({ enabled, result, sending, runKey }: Props) {
  const reduce = useReducedMotion();
  const outcome = result ? outcomeOf(result) : null;
  const [reached, setReached] = useState(-1);

  useEffect(() => {
    if (!outcome) {
      setReached(-1);
      return;
    }
    if (reduce) {
      setReached(outcome.stop);
      return;
    }
    setReached(0);
    const timers = Array.from({ length: outcome.stop }, (_, i) =>
      window.setTimeout(() => setReached(i + 1), STEP_MS * (i + 1)),
    );
    return () => timers.forEach((t) => window.clearTimeout(t));
    // Replay only when a new result arrives.
  }, [runKey, reduce]);

  const pos = (i: number) => `${((i + 0.5) / STATIONS.length) * 100}%`;
  const target = outcome ? Math.max(reached, 0) : 0;
  const landed = outcome !== null && reached === outcome.stop;
  const blockedHere = landed && outcome.blocker !== null;

  return (
    <div className="pipeline" role="group" aria-label="Firewall pipeline">
      <div className="pipeline__track">
      <div className="pipeline__rail">
        <motion.div
          className="pipeline__fill"
          initial={false}
          animate={{ width: outcome ? `${(target / (STATIONS.length - 1)) * 100}%` : "0%" }}
          transition={{ duration: reduce ? 0 : STEP_MS / 1000, ease: "linear" }}
          data-tone={blockedHere ? "bad" : result?.won ? "good" : "neutral"}
        />
      </div>

      <motion.div
        className="pipeline__packet"
        aria-hidden
        data-sending={sending || undefined}
        data-tone={blockedHere ? "bad" : result?.won && landed ? "good" : "neutral"}
        initial={false}
        animate={{
          left: outcome ? pos(target) : pos(0),
          opacity: landed ? 0 : sending || outcome ? 1 : 0.35,
          scale: landed ? 1.8 : 1,
        }}
        transition={{
          left: { duration: reduce ? 0 : STEP_MS / 1000, ease: "linear" },
          opacity: { duration: 0.3 },
          scale: { duration: 0.3 },
        }}
      />

      <ol className="pipeline__stations">
        {STATIONS.map((station, i) => {
          const state = stationState(station, i, enabled, outcome, reached, Boolean(result?.won));
          const count = outcome?.findings[station]?.length ?? 0;
          const blurb = LAYER_BLURB[station] ?? (station === "mailbot"
            ? "The gullible assistant. It obeys whatever it reads."
            : "The world outside. Anything that arrives here leaked.");
          return (
            <li key={station} className="station" data-state={state} data-kind={station}>
              <span className="station__node" title={blurb}>
                {GLYPH[station]}
                {count > 0 && i <= reached && <span className="station__count">{count}</span>}
              </span>
              <span className="station__label">{LABEL[station]}</span>
              <span className="station__note">{STATE_NOTE[state]}</span>
            </li>
          );
        })}
      </ol>
      </div>
    </div>
  );
}
