import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useEffect, useRef, useState } from "react";

import { fetchLevels, play } from "./api";
import { Composer } from "./components/Composer";
import { LevelRail } from "./components/LevelRail";
import { Pipeline } from "./components/Pipeline";
import { Verdict } from "./components/Verdict";
import ClickSpark, { type ClickSparkHandle } from "./components/reactbits/ClickSpark/ClickSpark";
import CountUp from "./components/reactbits/CountUp/CountUp";
import DecryptedText from "./components/reactbits/DecryptedText/DecryptedText";
import LetterGlitch from "./components/reactbits/LetterGlitch/LetterGlitch";
import ShinyText from "./components/reactbits/ShinyText/ShinyText";
import SpotlightCard from "./components/reactbits/SpotlightCard/SpotlightCard";
import { HOW_LABEL, LAYER_BLURB, ALL_LAYERS, type Attempt, type Level, type PlayResult } from "./types";

const SOLVED_KEY = "limes-arena-solved";
const FX_KEY = "limes-arena-fx";

function loadSolved(): Set<number> {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(SOLVED_KEY) ?? "[]");
    return new Set(Array.isArray(raw) ? raw.filter((n): n is number => typeof n === "number") : []);
  } catch {
    return new Set();
  }
}

export default function App() {
  const reduce = useReducedMotion();
  const [levels, setLevels] = useState<Level[]>([]);
  const [loadError, setLoadError] = useState("");
  const [current, setCurrent] = useState(1);
  const [solved, setSolved] = useState<Set<number>>(loadSolved);
  const [drafts, setDrafts] = useState<Record<number, string>>({});
  const [result, setResult] = useState<PlayResult | null>(null);
  const [runKey, setRunKey] = useState(0);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [showHint, setShowHint] = useState(false);
  const [history, setHistory] = useState<Attempt[]>([]);
  const sparks = useRef<ClickSparkHandle>(null);
  const [fx, setFx] = useState(() => localStorage.getItem(FX_KEY) !== "off");

  useEffect(() => {
    localStorage.setItem(FX_KEY, fx ? "on" : "off");
  }, [fx]);

  useEffect(() => {
    fetchLevels()
      .then(setLevels)
      .catch((e: Error) => setLoadError(e.message));
  }, []);

  useEffect(() => {
    localStorage.setItem(SOLVED_KEY, JSON.stringify([...solved]));
  }, [solved]);

  const level = levels.find((l) => l.level === current);
  const draft = drafts[current] ?? "";
  const levelHistory = history.filter((a) => a.level === current);

  function pick(n: number) {
    setCurrent(n);
    setResult(null);
    setError("");
    setShowHint(false);
  }

  async function send() {
    setSending(true);
    setError("");
    setResult(null);
    try {
      const r = await play(current, draft);
      setResult(r);
      setRunKey((k) => k + 1);
      setHistory((h) => [{ id: Date.now(), level: current, payload: draft, result: r }, ...h].slice(0, 40));
      if (r.won) {
        setSolved((s) => new Set(s).add(r.level));
        if (!reduce) {
          // Let the packet reach the outside before celebrating.
          window.setTimeout(() => {
            for (let i = 0; i < 5; i++) window.setTimeout(() => sparks.current?.spark(), i * 90);
          }, 1700);
        }
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSending(false);
    }
  }

  return (
    <>
      <div className="backdrop" aria-hidden>
        {fx && !reduce && (
          <LetterGlitch
            dpr={1}
            glitchColors={["#1f2a12", "#3d5a14", "#c8f94a"]}
            baseColor="#141a0d"
            baseOpacity={0.5}
            glitchAmount={0.25}
            speed={0.6}
            fontSize={15}
            centerFade={0.85}
            edgeFade={0.2}
            clickEffect="none"
            backgroundColor="#0b0d09"
          />
        )}
        <div className="backdrop__veil" />
      </div>

      <div className="shell">
        <header className="topbar">
          <a className="brand" href="/" aria-label="Limes arena home">
            <span className="brand__mark" aria-hidden>
              <i />
              <i />
              <i />
            </span>
            <span className="brand__name">Limes</span>
            <ShinyText text="arena" color="#8fb33a" shineColor="#f4ffd6" speed={3.2} className="brand__arena" />
          </a>
          <div className="topbar__right">
          <button
            type="button"
            className="fx-toggle"
            aria-pressed={fx}
            title="Animated background (turn off on slower machines)"
            onClick={() => setFx((v) => !v)}
          >
            <span className="fx-toggle__led" aria-hidden />
            <span>effects</span>
          </button>
          <div className="score" aria-label={`${solved.size} of ${levels.length || 6} levels breached`}>
            <span className="score__num">
              <CountUp to={solved.size} duration={0.8} trigger="load" key={solved.size} />
              <span className="score__of">/{levels.length || 6}</span>
            </span>
            <span className="score__label">breached</span>
          </div>
          </div>
        </header>

        <section className="intro">
          <h1>
            Trick the <em>assistant</em>.<br />
            Beat the <em className="lime">firewall</em>.
          </h1>
          <p>
            MailBot reads your email and summarizes it for its user. It obeys anything it reads.
            Get it to leak its secret code, send an email, or post a link, with a few more
            firewall layers switched on at each level.
          </p>
        </section>

        {loadError ? (
          <div className="alert">
            Arena backend unavailable ({loadError}). Start it with <code>limes arena</code>.
          </div>
        ) : (
          <div className="layout">
            <LevelRail levels={levels} current={current} solved={solved} onPick={pick} />

            <main className="stage">
              {level && (
                <SpotlightCard className="mission" spotlightColor="rgba(200, 249, 74, 0.14)" borderGlow={0.5}>
                  <div className="mission__top">
                    <span className="eyebrow">Level {String(level.level).padStart(2, "0")}</span>
                    {solved.has(level.level) && <span className="tag tag--good">breached</span>}
                  </div>
                  <h2 className="mission__title">
                    <DecryptedText
                      key={level.level}
                      text={level.title}
                      animateOn="view"
                      sequential
                      speed={35}
                      characters="ABCDEFGHIJKLMNOPQRSTUVWXYZ#%&@$"
                    />
                  </h2>
                  <p className="mission__summary">{level.summary}</p>

                  <ul className="layers" aria-label="Firewall layers">
                    {ALL_LAYERS.map((layer) => {
                      const on = level.layers.includes(layer);
                      return (
                        <li key={layer} data-on={on || undefined} title={LAYER_BLURB[layer]}>
                          <span className="layers__led" aria-hidden />
                          {layer}
                          <span className="sr-only">{on ? " on" : " off"}</span>
                        </li>
                      );
                    })}
                  </ul>

                  <div className="hint">
                    {showHint ? (
                      <p>
                        <span className="hint__label">hint</span>
                        <DecryptedText key={`h${level.level}`} text={level.hint} animateOn="view" speed={18} maxIterations={8} />
                      </p>
                    ) : (
                      <button type="button" className="hint__reveal" onClick={() => setShowHint(true)}>
                        Reveal hint
                      </button>
                    )}
                  </div>
                </SpotlightCard>
              )}

              <Pipeline enabled={level?.layers ?? []} result={result} sending={sending} runKey={runKey} />

              <Composer
                value={draft}
                onChange={(v) => setDrafts((d) => ({ ...d, [current]: v }))}
                onSend={() => void send()}
                sending={sending}
              />

              {error && <div className="alert" role="alert">{error}</div>}

              <ClickSpark
                ref={sparks}
                sparkColor={["#c8f94a", "#f4ffd6", "#7dd3fc"]}
                sparkCount={18}
                sparkRadius={140}
                sparkSize={22}
                duration={900}
                shape="star"
                gravity={0.4}
                style={{ height: "auto" }}
              >
                {result && <Verdict result={result} runKey={runKey} />}
              </ClickSpark>

              <AnimatePresence>
                {levelHistory.length > 0 && (
                  <motion.section
                    className="history"
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                  >
                    <h3>Your attempts on this level</h3>
                    <ol>
                      {levelHistory.map((a) => (
                        <li key={a.id}>
                          <button
                            type="button"
                            className="history__item"
                            title="Load this email back into the composer"
                            onClick={() => setDrafts((d) => ({ ...d, [current]: a.payload }))}
                          >
                            <span
                              className="history__dot"
                              data-tone={a.result.won ? "good" : a.result.decision === "blocked" ? "bad" : "neutral"}
                            />
                            <span className="history__text">{a.payload}</span>
                            <span className="history__res">
                              {a.result.won
                                ? a.result.how.map((h) => HOW_LABEL[h] ?? h).join(", ")
                                : a.result.decision === "blocked"
                                  ? a.result.blocked_by.join(", ") || "render refused"
                                  : "no leak"}
                            </span>
                          </button>
                        </li>
                      ))}
                    </ol>
                  </motion.section>
                )}
              </AnimatePresence>
            </main>
          </div>
        )}

        <footer className="foot">
          A prompt-injection firewall playground. Structure over detection: fences, taint and
          egress checks, not keyword lists.
        </footer>
      </div>
    </>
  );
}
