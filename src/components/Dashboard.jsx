import { useState } from "react";
import { getStatus, logout } from "../api.js";
import ApiKeysPanel from "./ApiKeysPanel.jsx";
import SignPanel from "./SignPanel.jsx";
import VerifyPanel from "./VerifyPanel.jsx";
import RevokePanel from "./RevokePanel.jsx";

const TABS = [
  { id: "sign", label: "Sign" },
  { id: "verify", label: "Verify" },
  { id: "revoke", label: "Revoke / Keys" },
];

export default function Dashboard({ session, onLogout }) {
  const { apiKey, keyLabel, managed } = session;
  const tabs = managed ? [...TABS, { id: "apikeys", label: "API keys" }] : TABS;
  const [status, setStatus] = useState(session.status);
  // Called after the server restarts with another key or domain.
  async function refreshStatus() {
    try {
      setStatus(await getStatus());
    } catch {
      /* keep the old status */
    }
  }
  const [activeTab, setActiveTab] = useState(status.signing ? "sign" : "verify");

  return (
    <div className="dashboard">
      <header className="topbar">
        <span className="brand">SEAL-rs</span>
        <div className="topbar-right">
          <span className="muted">
            {status.signing ? status.domain : "verify only"}
          </span>
          <button
            className="btn btn-secondary"
            onClick={async () => {
              if (managed) await logout();
              onLogout();
            }}
          >
            Sign out
          </button>
        </div>
      </header>

      <nav className="tabs">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            className={`tab ${activeTab === tab.id ? "tab-active" : ""}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <section className="panel">
        {activeTab === "sign" && <SignPanel status={status} apiKey={apiKey} />}
        {activeTab === "verify" && <VerifyPanel status={status} />}
        {activeTab === "apikeys" && <ApiKeysPanel />}
        {activeTab === "revoke" && <RevokePanel status={status} apiKey={apiKey} onServerChange={refreshStatus} />}
      </section>
    </div>
  );
}
