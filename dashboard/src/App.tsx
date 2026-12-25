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

type Route = "timeline" | "blocks" | "access" | "sharing" | "audit" | "publish" | "import" | "accounts";

// API owner pages (docs/design.md section 7). The API owner has no company, so company pages are not offered to it.
const OWNER_ROUTES: Route[] = ["publish", "access", "import", "accounts", "audit"];
const COMPANY_ROUTES: Route[] = ["timeline", "blocks", "access", "sharing", "audit"];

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
    if (!shown || meRef.current !== shown) return false; // signed out or replaced while waiting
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
    let waiting: Promise<boolean> | null = null; // one dialog, however many writes are refused at once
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
    setSessionEnded(false); // a deliberate sign out is not an expired session
    setMe(null);
  }

  if (checking) {
    return <p className="loading" role="status">Loading...</p>;
  }

  if (!me) {
    return (
      <Login
        sessionEnded={sessionEnded}
        onSignedIn={(signedIn, csrfToken) => {
          setCsrfToken(csrfToken);
          setSessionEnded(false);
          setMe(signedIn);
          const channel = new BroadcastChannel(SESSION_CHANNEL);
          channel.postMessage("signed-in"); // no identity in the message: other tabs ask the server
          channel.close();
        }}
      />
    );
  }

  const owner = me.role === "api_owner";
  const page = (owner ? OWNER_ROUTES : COMPANY_ROUTES).includes(route) ? route : owner ? "publish" : "timeline";

  return (
    // The key drops every page, row and dialog of the previous identity.
    <div className="app" key={JSON.stringify([me.company, me.username, me.role])}>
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
      <header className="topbar">
        <a className="brand" href="#/timeline">
          Horkos
        </a>
        <span className="company">{me.company}</span>
        <nav aria-label="Main">
          {owner ? (
            <>
              <a href="#/publish" aria-current={page === "publish" ? "page" : undefined}>
                Specification
              </a>
              <a href="#/access" aria-current={page === "access" ? "page" : undefined}>
                Access table
              </a>
              <a href="#/import" aria-current={page === "import" ? "page" : undefined}>
                Import
              </a>
              <a href="#/accounts" aria-current={page === "accounts" ? "page" : undefined}>
                Accounts
              </a>
            </>
          ) : (
            <>
              <a href="#/timeline" aria-current={page === "timeline" ? "page" : undefined}>
                Timeline
              </a>
              <a href="#/blocks" aria-current={page === "blocks" ? "page" : undefined}>
                Blocks
              </a>
              <a href="#/access" aria-current={page === "access" ? "page" : undefined}>
                Access table
              </a>
              <a href="#/sharing" aria-current={page === "sharing" ? "page" : undefined}>
                Sharing
              </a>
            </>
          )}
          <a href="#/audit" aria-current={page === "audit" ? "page" : undefined}>
            Audit
          </a>
        </nav>
        <div className="topbar-right">
          {!owner && <LearningBadge me={me} />}
          {!owner && <ModeSwitch me={me} />}
          <button type="button" className="link-btn who" title="Change password" onClick={() => setChangingPassword(true)}>
            {me.username} ({me.role})
          </button>
          <button type="button" className="btn" onClick={() => void signOut()}>
            Sign out
          </button>
        </div>
      </header>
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
  );
}
