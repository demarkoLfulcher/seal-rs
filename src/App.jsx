import { useState } from "react";
import Login from "./components/Login.jsx";
import Dashboard from "./components/Dashboard.jsx";

export default function App() {
  // session = { status, apiKey }. The backend has no user accounts, so the
  // "login" is checking the server is up and, if it asks for one, the API key.
  const [session, setSession] = useState(null);

  if (!session) {
    return <Login onLogin={setSession} />;
  }

  return <Dashboard session={session} onLogout={() => setSession(null)} />;
}
