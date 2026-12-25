import { useEffect, useRef, useState } from "react";
import { api, ApiError, onStaleCsrf, onStepUp, onUnauthorized, setCsrfToken } from "./api";
import { usePoll } from "./usePoll";
import type { LoginResponse, Me, Summary } from "./types";
import Login from "./pages/Login";
import { ChangePassword } from "./pages/Account";
import { StepUp } from "./pages/StepUp";
import Timeline from "./pages/Timeline";
import AccessTable from "./pages/AccessTable";
import Blocks from "./pages/Blocks";
import Shares from "./pages/Shares";
import Audit from "./pages/Audit";
import ModeSwitch from "./pages/ModeSwitch";
import LearningBadge from "./pages/LearningBadge";
import Publish from "./pages/Publish";
import Import from "./pages/Import";
import Accounts from "./pages/Accounts";
import { Icon } from "./pages/Icon";
import { NetworkMesh } from "./components/ReactBits";

type Route = "timeline" | "blocks" | "access" | "sharing" | "audit" | "publish" | "import" | "accounts";

// API owner pages (docs/design.md section 7). The API owner has no company, so company pages are not offered to it.
const OWNER_ROUTES: Route[] = ["publish", "import", "accounts"];
const COMPANY_ROUTES: Route[] = ["timeline", "blocks", "access", "sharing", "audit"];

const ROUTE_META: Record<Route, { label: string; group: string; sub: string }> = {
  timeline: { label: "Timeline", group: "Monitor", sub: "Live gateway decisions & request telemetry" },
  blocks: { label: "Blocks", group: "Monitor", sub: "Active revoked sessions & locked accounts" },
  access: { label: "Access table", group: "Policy", sub: "Route-level RBAC, ownership & rate rules" },
  sharing: { label: "Sharing", group: "Policy", sub: "Explicit cross-user record grants" },
  audit: { label: "Audit", group: "Policy", sub: "Refused requests and administrator actions" },
  publish: { label: "Specification", group: "Control", sub: "OpenAPI ingestion & path ID mapping" },
  import: { label: "Import", group: "Control", sub: "Ownership CSV dry-run & ingestion" },
  accounts: { label: "Accounts", group: "Control", sub: "Operator accounts & role management" },
};

function currentRoute(): Route {
  const hash = window.location.hash;
  if (hash.startsWith("#/blocks")) return "blocks";
  if (hash.startsWith("#/access")) return "access";
  if (hash.startsWith("#/sharing")) return "sharing";
  if (hash.startsWith("#/audit")) return "audit";
  if (hash.startsWith("#/publish")) return "publish";
  if (hash.startsWith("#/import")) return "import";
  if (hash.startsWith("#/accounts")) return "accounts";
  return "timeline";
}

// Crisp inline SVG nav glyphs (16x16, single stroke)
function NavIcon({ route }: { route: Route }) {
  return (
    <svg className="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      {route === "timeline" && <path d="M3 12h4l3-7 4 14 3-7h4" />}
      {route === "blocks" && (
        <>
          <circle cx="12" cy="12" r="9" />
          <path d="M5.7 5.7l12.6 12.6" />
        </>
      )}
      {route === "access" && (
        <>
          <path d="M12 3l8 3v6c0 5-3.4 8.3-8 9-4.6-.7-8-4-8-9V6l8-3z" />
          <path d="M9 12l2 2 4-4" />
        </>
      )}
      {route === "sharing" && (
        <>
          <circle cx="6" cy="12" r="3" />
          <circle cx="18" cy="6" r="3" />
          <circle cx="18" cy="18" r="3" />
          <path d="M8.7 10.7l6.6-3.4M8.7 13.3l6.6 3.4" />
        </>
      )}
      {route === "audit" && (
        <>
          <rect x="4" y="4" width="16" height="16" rx="2" />
          <path d="M8 9h8M8 13h8M8 17h5" />
        </>
      )}
      {route === "publish" && (
        <>
          <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z" />
          <path d="M14 3v5h5M12 12v6M9 15l3-3 3 3" />
        </>
      )}
      {route === "import" && (
        <>
          <path d="M12 3v12M8 11l4 4 4-4" />
          <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
        </>
      )}
      {route === "accounts" && (
        <>
          <circle cx="9" cy="8" r="3.5" />
          <path d="M3 19c0-3 2.7-5 6-5s6 2 6 5" />
          <circle cx="17.5" cy="9" r="2.5" />
          <path d="M17.5 14c2 0 3.5 1.3 3.5 3.5" />
        </>
      )}
    </svg>
  );
}

// Shows the alert-mode banner. Mounted only while signed in so it never polls unauthenticated.
function ModeBanner() {
  const summary = usePoll(() => api<Summary>("GET", "/summary?minutes=60"), 2000);
  if (summary.data?.mode !== "alert") return null;
  return (
    <p className="banner banner-alert" role="status">
      <Icon name="warning" /> Alert mode: access, rate and ID guessing detections are forwarded, not blocked.
    </p>
  );
}

const SESSION_CHANNEL = "horkos-session";

// The cookie is shared by all tabs, so another tab can change who this one is. Sign-in is announced on a channel;
// the poll covers everything else.
function SessionWatch({ check }: { check: () => Promise<boolean> }) {
  const { reload } = usePoll(check, 2000);
  useEffect(() => {
    const channel = new BroadcastChannel(SESSION_CHANNEL);
    channel.onmessage = () => void reload();
    return () => channel.close();
  }, [reload]);
  return null;
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checking, setChecking] = useState(true);
  const [sessionEnded, setSessionEnded] = useState(false);
  const [signOutFailed, setSignOutFailed] = useState(false);
  const [route, setRoute] = useState<Route>(currentRoute);

  const [stepUp, setStepUp] = useState<((fresh: boolean) => void) | null>(null);
  const [changingPassword, setChangingPassword] = useState(false);

  const meRef = useRef(me);
  meRef.current = me;

  // True when the session is still the one on screen (its token is refreshed). A different one replaces it.
  async function checkSession(): Promise<boolean> {
    const shown = meRef.current;
    const { csrf_token, username, company, role } = await api<LoginResponse>("GET", "/auth/me");
    if (!shown || meRef.current !== shown) return false;
    setCsrfToken(csrf_token);
    if (username === shown.username && company === shown.company && role === shown.role) return true;
    setSignOutFailed(false);
    setMe({ username, company, role });
    return false;
  }

  useEffect(() => {
    const onHash = () => setRoute(currentRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Restore the session on load. The CSRF token is kept in memory only.
  useEffect(() => {
    let active = true;
    api<LoginResponse>("GET", "/auth/me")
      .then((result) => {
        if (!active) return;
        setCsrfToken(result.csrf_token);
        setMe({ username: result.username, company: result.company, role: result.role });
      })
      .catch(() => {
        // not signed in: show Login
      })
      .finally(() => {
        if (active) setChecking(false);
      });
    return () => {
      active = false;
    };
  }, []);

  // Any 401 after sign-in ends the session: data is cleared by unmounting the pages.
  useEffect(() => {
    if (!me) {
      onUnauthorized(null);
      return;
    }
    onStaleCsrf(() => checkSession().catch(() => false));
    // One dialog, however many writes are refused at once.
    let waiting: Promise<boolean> | null = null;
    let cancel = () => {};
    onStepUp(() => (waiting ??= new Promise<boolean>((resolve) => {
      cancel = () => resolve(false);
      setStepUp(() => (fresh: boolean) => {
        waiting = null;
        setStepUp(null);
        resolve(fresh);
      });
    })));
    onUnauthorized(() => {
      setCsrfToken(null);
      setSessionEnded(true);
      setMe(null);
    });
    return () => {
      onUnauthorized(null);
      onStaleCsrf(null);
      onStepUp(null);
      // A write and a dialog of the previous identity must not carry over to the next one.
      cancel();
      setStepUp(null);
      setChangingPassword(false);
    };
  }, [me]);

  async function signOut() {
    setSignOutFailed(false);
    try {
      await api<void>("POST", "/auth/logout");
    } catch (err) {
      // The session cookie is HttpOnly: only the server can end it, so do not claim to be signed out.
      if (!(err instanceof ApiError && err.status === 401)) {
        setSignOutFailed(true);
        return;
      }
    }
    setCsrfToken(null);
    // A deliberate sign out is not an expired session.
    setSessionEnded(false);
    setMe(null);
  }

  if (checking) {
    return (
      <div className="loading-shell">
        <NetworkMesh density={20} />
        <p className="loading" role="status">Initializing Horkos gateway console...</p>
      </div>
    );
  }

  if (!me) {
    return (
      <div className="login-shell">
        <NetworkMesh density={32} />
        <Login
          sessionEnded={sessionEnded}
          onSignedIn={(signedIn, csrfToken) => {
            setCsrfToken(csrfToken);
            setSessionEnded(false);
            setMe(signedIn);
            const channel = new BroadcastChannel(SESSION_CHANNEL);
            // No identity in the message: other tabs ask the server.
            channel.postMessage("signed-in");
            channel.close();
          }}
        />
      </div>
    );
  }

  const owner = me.role === "api_owner";
  const allowed = owner ? OWNER_ROUTES : COMPANY_ROUTES;
  const page = allowed.includes(route) ? route : owner ? "publish" : "timeline";
  const meta = ROUTE_META[page];

  return (
    // The key drops every page, row and dialog of the previous identity.
    <div className="app noc-shell" key={JSON.stringify([me.company, me.username, me.role])}>
      <SessionWatch check={checkSession} />
      {/* preventDefault keeps the hash route; focus moves to the content instead */}
      <a
        className="skip-link"
        href="#content"
        onClick={(e) => {
          e.preventDefault();
          document.getElementById("content")?.focus();
        }}
      >
        Skip to content
      </a>

      {/* Persistent left Network Operations sidebar */}
      <aside className="sidebar" aria-label="Console sidebar">
        <div className="sidebar-brand">
          <a className="brand" href={owner ? "#/publish" : "#/timeline"}>
            <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
              <rect width="24" height="24" rx="6" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
              <path d="M7 6v12M17 6v12M7 12h10" stroke="#e2e8f0" strokeWidth="2.2" strokeLinecap="round" />
              <circle cx="12" cy="12" r="2" fill="#38bdf8" />
            </svg>
            <span className="brand-text">
              <strong>Horkos</strong>
              <span className="brand-sub">API Gateway</span>
            </span>
          </a>
        </div>

        <div className="sidebar-node-card">
          <span className="node-status-dot" aria-hidden="true" />
          <div className="node-meta">
            <span className="node-label">Tenant</span>
            <span className="company">{me.company ?? "platform"}</span>
          </div>
        </div>

        <nav aria-label="Main" className="sidebar-nav">
          {owner ? (
            <div className="nav-group">
              <span className="nav-group-label">Control plane</span>
              <a href="#/publish" aria-current={page === "publish" ? "page" : undefined}>
                <NavIcon route="publish" />
                <span>Specification</span>
              </a>
              <a href="#/import" aria-current={page === "import" ? "page" : undefined}>
                <NavIcon route="import" />
                <span>Import</span>
              </a>
              <a href="#/accounts" aria-current={page === "accounts" ? "page" : undefined}>
                <NavIcon route="accounts" />
                <span>Accounts</span>
              </a>
            </div>
          ) : (
            <>
              <div className="nav-group">
                <span className="nav-group-label">Telemetry</span>
                <a href="#/timeline" aria-current={page === "timeline" ? "page" : undefined}>
                  <NavIcon route="timeline" />
                  <span>Timeline</span>
                </a>
                <a href="#/blocks" aria-current={page === "blocks" ? "page" : undefined}>
                  <NavIcon route="blocks" />
                  <span>Blocks</span>
                </a>
              </div>
              <div className="nav-group">
                <span className="nav-group-label">Policy &amp; audit</span>
                <a href="#/access" aria-current={page === "access" ? "page" : undefined}>
                  <NavIcon route="access" />
                  <span>Access table</span>
                </a>
                <a href="#/sharing" aria-current={page === "sharing" ? "page" : undefined}>
                  <NavIcon route="sharing" />
                  <span>Sharing</span>
                </a>
                <a href="#/audit" aria-current={page === "audit" ? "page" : undefined}>
                  <NavIcon route="audit" />
                  <span>Audit</span>
                </a>
              </div>
            </>
          )}
        </nav>

        <div className="sidebar-controls">
          {!owner && <LearningBadge me={me} />}
          {!owner && <ModeSwitch me={me} />}
        </div>

        <div className="sidebar-footer">
          <button type="button" className="who-btn" title="Change password" onClick={() => setChangingPassword(true)}>
            <span className="who-avatar" aria-hidden="true">{me.username.slice(0, 1).toUpperCase()}</span>
            <span className="who-text">
              <span className="who-name">{me.username}</span>
              <span className="who-role">{me.role}</span>
            </span>
          </button>
          <button type="button" className="btn btn-ghost signout-btn" onClick={() => void signOut()}>
            Sign out
          </button>
        </div>
      </aside>

      {/* Main viewport column */}
      <div className="workspace">
        <header className="context-bar">
          <div className="context-crumb">
            <span className="crumb-group">{meta.group}</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-page">{meta.label}</span>
          </div>
          <p className="context-sub">{meta.sub}</p>
        </header>

        {!owner && <ModeBanner />}

        <main id="content" className="content" tabIndex={-1}>
          {signOutFailed && (
            <p className="error" role="alert">
              Sign-out failed. You are still signed in. Try again.
            </p>
          )}
          {page === "timeline" && <Timeline me={me} />}
          {page === "blocks" && <Blocks me={me} />}
          {page === "access" && <AccessTable me={me} />}
          {page === "sharing" && <Shares me={me} />}
          {page === "audit" && <Audit me={me} />}
          {page === "publish" && <Publish me={me} />}
          {page === "import" && <Import me={me} />}
          {page === "accounts" && <Accounts me={me} />}
        </main>
      </div>

      {changingPassword && (
        <ChangePassword
          onClose={() => setChangingPassword(false)}
          onChanged={() => {
            setCsrfToken(null);
            setSessionEnded(true);
            setMe(null);
          }}
        />
      )}
      {stepUp && <StepUp onDone={stepUp} />}
    </div>
  );
}
