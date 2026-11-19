// src/components/scan/YaraMetadata.tsx
// Free-form key/value pairs attached to a YARA rule (description, severity, ...).

export default function YaraMetadata({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data ?? {});
  if (entries.length === 0) return null;

  return (
    <ul className="meta-list">
      {entries.map(([key, value]) => (
        <li key={key}>
          <span className="muted">{key}:</span>{" "}
          {typeof value === "string" ? value : JSON.stringify(value)}
        </li>
      ))}
    </ul>
  );
}
