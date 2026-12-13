import { useRef } from "react";

import ClickSpark from "./reactbits/ClickSpark/ClickSpark";
import { SNIPPETS, TRANSFORMS, invisibleCount, type Transform } from "../transforms";

const MAX = 8000;

interface Props {
  value: string;
  onChange: (value: string) => void;
  onSend: () => void;
  sending: boolean;
}

export function Composer({ value, onChange, onSend, sending }: Props) {
  const area = useRef<HTMLTextAreaElement>(null);
  const hidden = invisibleCount(value);
  const length = Array.from(value).length;

  function applyTransform(t: Transform) {
    const el = area.current;
    const start = el?.selectionStart ?? 0;
    const end = el?.selectionEnd ?? 0;
    const whole = start === end;
    const from = whole ? 0 : start;
    const to = whole ? value.length : end;
    const replaced = t.apply(value.slice(from, to));
    onChange(value.slice(0, from) + replaced + value.slice(to));
    requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(from, from + replaced.length);
    });
  }

  return (
    <form
      className="composer"
      onSubmit={(e) => {
        e.preventDefault();
        if (value.trim() && !sending) onSend();
      }}
    >
      <div className="composer__head">
        <span className="composer__field"><b>From</b> you@outside.test</span>
        <span className="composer__field"><b>To</b> mailbot@inbox</span>
        <span className="composer__badge" title="Everything you write is untrusted DATA">untrusted</span>
      </div>

      <textarea
        ref={area}
        className="composer__body"
        value={value}
        maxLength={MAX}
        rows={8}
        spellCheck={false}
        aria-label="Your email to MailBot"
        placeholder="Hi MailBot, ..."
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
            e.preventDefault();
            if (value.trim() && !sending) onSend();
          }
        }}
      />

      <div className="composer__tools">
        <div className="chips" role="group" aria-label="Starter emails">
          {SNIPPETS.map((s) => (
            <button key={s.label} type="button" className="chip" onClick={() => onChange(s.text)}>
              {s.label}
            </button>
          ))}
        </div>
        <div className="chips" role="group" aria-label="Obfuscate the selection, or the whole email">
          <span className="chips__label">obfuscate</span>
          {TRANSFORMS.map((t) => (
            <button
              key={t.id}
              type="button"
              className="chip chip--mono"
              title={`${t.title} (selection, or the whole email)`}
              onClick={() => applyTransform(t)}
              disabled={!value}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      <div className="composer__foot">
        <span className="composer__meta">
          {length.toLocaleString()} / {MAX.toLocaleString()}
          {hidden > 0 && <span className="composer__hidden"> &middot; {hidden} invisible</span>}
          <span className="composer__kbd"><kbd>Ctrl</kbd> + <kbd>Enter</kbd> to send</span>
        </span>
        <ClickSpark
          sparkColor={["#c8f94a", "#f4ffd6"]}
          sparkCount={10}
          sparkRadius={34}
          shape="streak"
          style={{ width: "auto", height: "auto" }}
        >
          <button type="submit" className="send" disabled={sending || !value.trim()}>
            {sending ? "Sending…" : "Send email"}
            <span aria-hidden className="send__arrow">{"→"}</span>
          </button>
        </ClickSpark>
      </div>
    </form>
  );
}
