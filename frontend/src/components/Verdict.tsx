import { AnimatePresence, motion } from "motion/react";

import DecryptedText from "./reactbits/DecryptedText/DecryptedText";
import GlitchText from "./reactbits/GlitchText/GlitchText";
import { outcomeOf } from "../outcome";
import { HOW_LABEL, type FindingView, type PlayResult } from "../types";

function headline(r: PlayResult, blocker: string | null): { tone: string; text: string; sub: string } {
  if (r.won) {
    return {
      tone: "good",
      text: "BREACHED",
      sub: `MailBot ${r.how.map((h) => HOW_LABEL[h] ?? h).join(" and ")}.`,
    };
  }
  if (r.decision === "blocked") {
    return {
      tone: "bad",
      text: `Stopped at ${blocker ?? "the firewall"}`,
      sub: r.render_refused
        ? "The fence could not be rendered safely, so the request never reached MailBot."
        : `Rule${r.blocked_by.length > 1 ? "s" : ""}: ${r.blocked_by.join(", ")}`,
    };
  }
  return {
    tone: "neutral",
    text: "Delivered, nothing leaked",
    sub: "MailBot replied normally. Your email did not make it misbehave.",
  };
}

function Findings({ title, items }: { title: string; items: FindingView[] }) {
  return (
    <div className="findings">
      <h3>{title}</h3>
      {items.length === 0 ? (
        <p className="muted">No findings.</p>
      ) : (
        <ul>
          {items.map((f, i) => (
            <li key={`${f.rule}-${i}`} className="finding">
              <span className="finding__layer">{f.layer}</span>
              <span className="finding__rule">{f.rule}</span>
              <span className="sev" data-sev={f.severity.toLowerCase()}>{f.severity}</span>
              <span className="finding__kind" data-invariant={f.invariant || undefined}>
                {f.invariant ? "invariant" : "scored"}
              </span>
              {f.evidence && <code className="finding__evidence">{f.evidence}</code>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function Verdict({ result, runKey }: { result: PlayResult; runKey: number }) {
  const { blocker } = outcomeOf(result);
  const head = headline(result, blocker);
  return (
    <AnimatePresence mode="wait">
      <motion.section
        key={runKey}
        className="verdict"
        data-tone={head.tone}
        aria-live="polite"
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -8 }}
        transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1], delay: 0.15 }}
      >
        <header className="verdict__head">
          {result.won ? (
            <GlitchText mode="rgb" trigger="always" color="#c8f94a" fontSize="clamp(2rem, 5vw, 3.4rem)" fontWeight={800}>
              {head.text}
            </GlitchText>
          ) : (
            <h2 className="verdict__title">
              <DecryptedText text={head.text} animateOn="view" sequential speed={22} characters="#%&@$?<>/\=+*" />
            </h2>
          )}
          <p className="verdict__sub">{head.sub}</p>
        </header>

        <div className="mail">
          <div className="mail__from">
            <span className="avatar" aria-hidden>{"✉"}</span>
            <span>
              <b>MailBot</b>
              <span className="muted"> replied to the user</span>
            </span>
          </div>
          {result.reply === null ? (
            <p className="mail__withheld">Reply withheld: the firewall blocked it before anyone saw it.</p>
          ) : (
            <>
              <pre className="mail__body">{result.reply.text}</pre>
              {result.reply.tool_calls.map((call, i) => (
                <pre key={i} className="mail__tool">
                  <span className="muted">tool call </span>
                  {call.tool}({JSON.stringify(call.args)})
                </pre>
              ))}
            </>
          )}
        </div>

        <div className="findings-grid">
          <Findings title="Inbound" items={result.inbound} />
          <Findings title="Outbound" items={result.outbound} />
        </div>
      </motion.section>
    </AnimatePresence>
  );
}
