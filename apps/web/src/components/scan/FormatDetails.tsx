// src/components/scan/FormatDetails.tsx
// Details that depend on the file format: executable, PDF, ZIP or image.
// A generic file has nothing more to show, so nothing is displayed for it.
import { formatBytes, formatDate } from "../../lib/format";
import { isExecutable, isImage, isPdf, isZip } from "../../types";
import type {
  BinaryMetadata,
  FormatMetadata,
  ImageMetadata,
  PdfMetadata,
  ZipMetadata,
} from "../../types";

/** Same limit as the backend: above it, a section looks packed or encrypted. */
const HIGH_ENTROPY = 7.2;

export default function FormatDetails({ format }: { format: FormatMetadata }) {
  if (isExecutable(format)) return <ExecutableDetails meta={format} />;
  if (isPdf(format)) return <PdfDetails meta={format} />;
  if (isZip(format)) return <ZipDetails meta={format} />;
  if (isImage(format)) return <ImageDetails meta={format} />;
  return null;
}

function ExecutableDetails({ meta }: { meta: BinaryMetadata }) {
  const sections = meta.sections ?? [];

  return (
    <section className="card">
      <h3>{meta.format} executable</h3>
      <dl className="kv">
        <dt>Machine</dt>
        <dd>{meta.machine ?? "unknown"}</dd>
        <dt>Entry point</dt>
        <dd>{meta.entry_point === null ? "unknown" : `0x${meta.entry_point.toString(16)}`}</dd>
        <dt>Compile time</dt>
        <dd>{meta.compile_time ? formatDate(meta.compile_time) : "not available"}</dd>
      </dl>

      {sections.length > 0 && (
        <>
          <h4>Sections ({sections.length})</h4>
          <div className="table-wrapper">
            <table className="mini-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Virtual size</th>
                  <th>Raw size</th>
                  <th>Entropy</th>
                </tr>
              </thead>
              <tbody>
                {sections.map((section, i) => (
                  <tr key={i}>
                    <td>{section.name || "(no name)"}</td>
                    <td>{formatBytes(section.virtual_size)}</td>
                    <td>{formatBytes(section.raw_size)}</td>
                    <td className={section.entropy > HIGH_ENTROPY ? "entropy--high" : undefined}>
                      {section.entropy.toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      <NameList title="Imports" names={meta.imports ?? []} />
      <NameList title="Exports" names={meta.exports ?? []} />
    </section>
  );
}

/** A long list of names, folded so it does not take over the page. */
function NameList({ title, names }: { title: string; names: string[] }) {
  if (names.length === 0) return null;

  return (
    <details className="fold">
      <summary>
        {title} ({names.length})
      </summary>
      <ul className="plain-list scroll-list">
        {names.map((name, i) => (
          <li key={i}>
            <code>{name}</code>
          </li>
        ))}
      </ul>
    </details>
  );
}

function PdfDetails({ meta }: { meta: PdfMetadata }) {
  return (
    <section className="card">
      <h3>PDF document</h3>
      <dl className="kv">
        <dt>Version</dt>
        <dd>{meta.version}</dd>
        <dt>Pages</dt>
        <dd>{meta.page_count ?? "unknown"}</dd>
        <dt>Title</dt>
        <dd>{meta.title ?? "none"}</dd>
        <dt>Author</dt>
        <dd>{meta.author ?? "none"}</dd>
        <dt>Encrypted</dt>
        <dd>{meta.is_encrypted ? "yes" : "no"}</dd>
      </dl>
    </section>
  );
}

function ZipDetails({ meta }: { meta: ZipMetadata }) {
  const files = meta.files ?? [];

  return (
    <section className="card">
      <h3>ZIP archive</h3>
      <dl className="kv">
        <dt>Files</dt>
        <dd>{meta.file_count}</dd>
        <dt>Total size</dt>
        <dd>{formatBytes(meta.total_uncompressed_size)}</dd>
      </dl>

      {files.length > 0 && (
        <details className="fold" open={files.length <= 10}>
          <summary>Content ({files.length})</summary>
          <ul className="plain-list scroll-list">
            {files.map((file, i) => (
              <li key={i}>
                <code>{file.path}</code>{" "}
                <span className="muted">
                  {file.is_directory ? "folder" : formatBytes(file.size)}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function ImageDetails({ meta }: { meta: ImageMetadata }) {
  return (
    <section className="card">
      <h3>Image</h3>
      <dl className="kv">
        <dt>Dimensions</dt>
        <dd>
          {meta.width} x {meta.height} px
        </dd>
        <dt>Color type</dt>
        <dd>{meta.color_type}</dd>
      </dl>
    </section>
  );
}
