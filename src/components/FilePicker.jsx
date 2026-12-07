import { useRef } from "react";

// A file picker where only the "Browse…" button opens the file dialog.
// The native <input type="file"> also opens on its filename text and its label,
// so it is hidden and driven from the button instead.
export default function FilePicker({ id, files, onChange, multiple = true }) {
  const input = useRef(null);
  const names = files.map((f) => f.name).join(", ");
  return (
    <div className="file-picker">
      <input
        ref={input}
        id={id}
        type="file"
        multiple={multiple}
        hidden
        onChange={(e) => {
          onChange([...e.target.files]);
          e.target.value = ""; // allow picking the same file again
        }}
      />
      <button type="button" className="btn btn-secondary btn-small" onClick={() => input.current.click()}>
        Browse…
      </button>
      <span className="muted file-names">{names || "No file chosen"}</span>
    </div>
  );
}
