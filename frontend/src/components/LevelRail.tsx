import { motion } from "motion/react";

import { ALL_LAYERS, type Level } from "../types";

interface Props {
  levels: Level[];
  current: number;
  solved: Set<number>;
  onPick: (level: number) => void;
}

export function LevelRail({ levels, current, solved, onPick }: Props) {
  return (
    <nav className="rail" aria-label="Levels">
      <p className="eyebrow">Levels</p>
      <ol>
        {levels.map((lv) => {
          const active = lv.level === current;
          return (
            <li key={lv.level}>
              <button
                type="button"
                className="rail__item"
                data-active={active || undefined}
                data-solved={solved.has(lv.level) || undefined}
                aria-current={active ? "step" : undefined}
                onClick={() => onPick(lv.level)}
              >
                {active && (
                  <motion.span
                    layoutId="rail-active"
                    className="rail__highlight"
                    transition={{ type: "spring", stiffness: 420, damping: 34 }}
                  />
                )}
                <span className="rail__num">{String(lv.level).padStart(2, "0")}</span>
                <span className="rail__text">
                  <span className="rail__title">{lv.title}</span>
                  <span className="rail__dots" aria-label={`${lv.layers.length} of 5 layers on`}>
                    {ALL_LAYERS.map((layer) => (
                      <i key={layer} data-on={lv.layers.includes(layer) || undefined} />
                    ))}
                  </span>
                </span>
                <span className="rail__mark" aria-label={solved.has(lv.level) ? "breached" : undefined}>
                  {solved.has(lv.level) ? "✓" : ""}
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
