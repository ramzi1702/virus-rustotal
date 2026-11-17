// src/components/scan/ViewToggle.tsx
// Switch between the simple result and the advanced one.

type Props = {
  advanced: boolean;
  onChange: (advanced: boolean) => void;
};

export default function ViewToggle({ advanced, onChange }: Props) {
  return (
    <div className="toggle" role="group" aria-label="Result view">
      <button
        type="button"
        className={`toggle__option ${advanced ? "" : "toggle__option--active"}`}
        aria-pressed={!advanced}
        onClick={() => onChange(false)}
      >
        Simple
      </button>
      <button
        type="button"
        className={`toggle__option ${advanced ? "toggle__option--active" : ""}`}
        aria-pressed={advanced}
        onClick={() => onChange(true)}
      >
        Advanced
      </button>
    </div>
  );
}
