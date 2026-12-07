import { overall } from "../api.js";

function Fact({ label, value, mono }) {
  if (value === null || value === undefined || value === "") return null;
  return (
    <>
      <dt>{label}</dt>
      <dd className={mono ? "mono" : undefined}>{value}</dd>
    </>
  );
}

const STATUS_LABEL = {
  valid: "Valid",
  unauthenticated: "Unauthenticated",
  not_validated: "Not validated",
  invalid: "Invalid",
  revoked: "Revoked",
};

const BADGE = {
  valid: "badge-active",
  revoked: "badge-revoked",
  invalid: "badge-invalid",
};

function Record({ r }) {
  const verified = r.status === "valid" || r.status === "unauthenticated";
  const pre = verified ? "" : "Unverified ";
  return (
    <div className="record">
      <div className="record-title">
        <strong>Record #{r.number}</strong>
        <span className={`badge ${BADGE[r.status] || "badge-muted"}`}>
          {STATUS_LABEL[r.status] || r.status}
        </span>
        {r.message && <span className="muted">{r.message}</span>}
      </div>
      <dl className="facts">
        <Fact
          label={`${pre}Signed by`}
          value={r.signed_by ? r.signed_by + (r.user_id ? ` (user ${r.user_id})` : "") : null}
        />
        <Fact label={`${pre}Signed on`} value={r.signed_on} />
        <Fact label="Copyright" value={r.copyright} />
        <Fact label="Comment" value={r.info || r.comment} />
        <Fact label="Covers" value={r.span} />
        <Fact label="Inside" value={r.embedded_in} />
        <Fact
          label="Key"
          value={r.key_algorithm ? `${r.key_algorithm} ${r.key_bits} bits` : null}
        />
        <Fact label="Key source" value={r.key_source} />
      </dl>
      <Notes errors={r.errors} warnings={r.warnings} />
    </div>
  );
}

function Notes({ errors = [], warnings = [], infos = [] }) {
  if (!errors.length && !warnings.length && !infos.length) return null;
  return (
    <ul className="notes">
      {errors.map((m, i) => (
        <li key={`e${i}`} className="note-err">{m}</li>
      ))}
      {warnings.map((m, i) => (
        <li key={`w${i}`} className="note-warn">{m}</li>
      ))}
      {infos.map((m, i) => (
        <li key={`i${i}`}>{m}</li>
      ))}
    </ul>
  );
}

export default function Report({ report, title }) {
  const v = overall(report);
  return (
    <div className={`verdict verdict-${v.cls}`}>
      <div className="verdict-label">{v.label}</div>
      <div className="verdict-message">
        {title || report.file}
        {report.format ? ` · ${report.format}` : ""}
      </div>
      {report.records.map((r) => (
        <Record key={r.number} r={r} />
      ))}
      <Notes infos={report.messages} warnings={report.warnings} />
    </div>
  );
}
