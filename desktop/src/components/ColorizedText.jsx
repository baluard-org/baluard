import { For } from "solid-js";

// Character classes are defined once and shared with the CSS tokens:
// letters inherit the base color; digits and symbols tint so secrets
// transcribe correctly at a glance (see --color-digit / --color-symbol).
const CLASSES = [
  [/\d/, "text-[var(--color-digit)]"],
  [/[^a-zA-Z0-9]/, "text-[var(--color-symbol)]"],
];

function spanClass(ch) {
  for (const [re, cls] of CLASSES) {
    if (re.test(ch)) return cls;
  }
  return "";
}

export default function ColorizedText(props) {
  const text = () => props.text || "";
  return (
    <For each={[...text()]}>
      {(ch) => {
        const cls = spanClass(ch);
        return cls ? (
          <span class={cls}>{ch}</span>
        ) : (
          ch
        );
      }}
    </For>
  );
}
