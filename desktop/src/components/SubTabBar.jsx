import { For } from "solid-js";

function handleKeyDown(e, index, tabs, onChange) {
  if (!tabs || tabs.length === 0) return;
  let nextIndex = null;
  if (e.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
  else if (e.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
  else if (e.key === "Home") nextIndex = 0;
  else if (e.key === "End") nextIndex = tabs.length - 1;
  if (nextIndex === null) return;
  e.preventDefault();
  const nextTab = tabs[nextIndex];
  onChange(nextTab.id);
  e.currentTarget.parentElement
    ?.querySelector(`[data-testid="settings-tab-${nextTab.id}"]`)
    ?.focus();
}

export default function SubTabBar(props) {
  return (
    <div
      role="tablist"
      aria-label={props.label}
      class="flex flex-wrap items-center gap-1.5 pb-3 border-b border-[var(--color-border)]"
    >
      <For each={props.tabs}>
        {(tab, index) => (
          <button
            type="button"
            id={`settings-subtab-${tab.id}`}
            role="tab"
            aria-selected={props.active === tab.id ? "true" : "false"}
            aria-controls={`settings-tabpanel-${tab.id}`}
            tabIndex={props.active === tab.id ? 0 : -1}
            data-testid={`settings-tab-${tab.id}`}
            onClick={() => props.onChange(tab.id)}
            onKeyDown={(e) => handleKeyDown(e, index(), props.tabs, props.onChange)}
            class={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
              props.active === tab.id
                ? "bg-[var(--color-primary)] text-[var(--color-primary-text)]"
                : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)]"
            }`}
          >
            {tab.label}
          </button>
        )}
      </For>
    </div>
  );
}
