import { useEffect, useRef, useState } from "react";
import { getKeys, getStatus, logout } from "../api.js";
import ApiKeysPanel from "./ApiKeysPanel.jsx";
import SignPanel from "./SignPanel.jsx";
import VerifyPanel from "./VerifyPanel.jsx";
import RevokePanel from "./RevokePanel.jsx";
import SettingsDialog from "./SettingsDialog.jsx";

const TABS = [
  { id: "sign", label: "Sign" },
  { id: "verify", label: "Verify" },
  { id: "revoke", label: "Revoke / Keys" },
];

export default function Dashboard({ session, onLogout }) {
  const { apiKey, keyLabel, managed } = session;
  const tabs = managed ? [...TABS, { id: "apikeys", label: "API keys" }] : TABS;
  const [status, setStatus] = useState(session.status);
  // Name of the signing key in use (and whether it is locked), for the top bar.
  // Only the dev helper knows key names; sealserver itself does not.
  const [activeKey, setActiveKey] = useState(null);
  async function loadActiveKey() {
    if (!managed) return;
    try {
      const k = await getKeys(apiKey);
      setActiveKey(k.active ? { name: k.active, locked: !!k.locked } : null);
    } catch {
      /* keep the old name */
    }
  }
  useEffect(() => {
    loadActiveKey();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  // Called after the server restarts with another key or domain.
  async function refreshStatus() {
    try {
      setStatus(await getStatus());
    } catch {
      /* keep the old status */
    }
    await loadActiveKey();
  }
  const [activeTab, setActiveTab] = useState(status.signing ? "sign" : "verify");
  const [showSettings, setShowSettings] = useState(false);
  // Bumped after settings change, so the open tab reloads what it shows.
  const [version, setVersion] = useState(0);
  const settingsSaved = useRef(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef(null);
  // Close the menu on a click outside it or on Escape.
  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e) => menuRef.current && !menuRef.current.contains(e.target) && setMenuOpen(false);
    const onKey = (e) => e.key === "Escape" && setMenuOpen(false);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [menuOpen]);

  return (
    <>
      {/* Full-width dark bar; the content inside lines up with the page below. */}
      <header className="topbar-bar">
        <div className="topbar">
        <span className="brand">SEAL-rs</span>
        <div className="topbar-right">
          <span className="muted" title={status.signing ? `Signing as ${status.domain}` : "No key can sign right now"}>
            {activeKey
              ? `${activeKey.name}${activeKey.locked ? " (locked)" : ""}`
              : status.signing
                ? status.domain
                : "verify only"}
          </span>
          <div className="menu" ref={menuRef}>
            <button
              type="button"
              className="menu-button"
              aria-label="Menu"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((o) => !o)}
            >
              <span />
              <span />
              <span />
            </button>
            {menuOpen && (
              <div className="menu-list" role="menu">
                {managed && (
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setMenuOpen(false);
                      setShowSettings(true);
                    }}
                  >
                    ⚙ Settings
                  </button>
                )}
                <button
                  type="button"
                  role="menuitem"
                  onClick={async () => {
                    setMenuOpen(false);
                    if (managed) await logout();
                    onLogout();
                  }}
                >
                  ↪ Sign out
                </button>
              </div>
            )}
          </div>
        </div>
        </div>
      </header>

      <div className="dashboard">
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

      <section className="panel" key={version}>
        {activeTab === "sign" && <SignPanel status={status} apiKey={apiKey} keyName={activeKey?.name} onServerChange={refreshStatus} />}
        {activeTab === "verify" && <VerifyPanel status={status} />}
        {activeTab === "apikeys" && <ApiKeysPanel />}
        {activeTab === "revoke" && <RevokePanel status={status} apiKey={apiKey} onServerChange={refreshStatus} />}
      </section>

      {showSettings && (
        <SettingsDialog
          apiKey={apiKey}
          onClose={() => {
            setShowSettings(false);
            if (settingsSaved.current) setVersion((v) => v + 1);
            settingsSaved.current = false;
          }}
          onServerChange={async () => {
            settingsSaved.current = true;
            await refreshStatus();
          }}
        />
      )}
      </div>
    </>
  );
}
