import { useState } from "react";

// Shows a newly created API key once, with a copy button.
export default function NewKeyBox({ apiKey, children }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="new-key">
      <strong>Copy this API key now. It won't be shown again.</strong>
      <div className="row">
        <code className="block grow">{apiKey}</code>
        <button
          type="button"
          className="btn btn-secondary btn-small"
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(apiKey);
              setCopied(true);
            } catch {
              /* select it by hand */
            }
          }}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      {children}
    </div>
  );
}
