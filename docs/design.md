# Dashboard design

Scope: FR-17, FR-18, FR-19, NFR-08; section 7 adds the current BRD screens. API shapes are in `contracts.md` section 11. Desktop first (1280px), usable at 1024px,
light theme only.

## 1. Rules for every screen
- The server decides access. Hiding or disabling a control is for clarity only. Viewers see admin controls disabled
  with the text "Admin role required".
- Company, user and role come from `GET /auth/me`. The UI never sends a company.
- All event, specification and audit strings are attacker-influenced: render as text nodes only. No HTML, Markdown or
  links built from data.
- CSP is `default-src 'self'`: local CSS file, system fonts, inline SVG icons; no CDN, `style="..."` markup or inline script.
- The CSRF token is held in memory (refetch with `/auth/me` on reload). Nothing sensitive goes in local storage or URLs.
- On 401 or logout: clear all loaded data and show Login with "Your session ended. Sign in again."

## 2. Layout
```
Top bar:  Horkos | company | Timeline  Access table  Audit | [Learning badge] [Mode switch] | username (role), Sign out
Banner:   alert mode or connection problem, when it applies
Content:  one column, max width 1280px
```

### Login
Centred 360px card: Username, Password, **Sign in**. Errors, above the form:
- 401: "Username or password is wrong." (never says which)
- 429: "Too many attempts. Wait a moment, then try again."
- Other: "Sign-in is unavailable. Try again."

The button is disabled and reads "Signing in..." while waiting. Password is cleared after a failure.

### Timeline (home)
1. Five count cards, one per decision (`/summary`), plus "Open incidents".
2. Stacked bar chart of the last 60 minutes (`/timeline`), fixed legend with icon and word. A **Show as table** toggle
   gives the same numbers as a table.
3. Filters: decision (select), user ID (text), **Clear**.
4. Event table, newest first: Time, Decision, User, Operation, Reason, Status, Count. **Load older** uses `next`.

Refresh every second, so a new event shows within 2 seconds; pause when the tab is hidden. A **Pause updates** button is always shown. While focus or
pointer is in the table, or older rows are loaded, new rows wait behind "N new events, show". Grouped rows show
"x50" with the accessible text "50 similar events".

### Detail drawer
Opens from the right (480px) when a row is activated. Order:
1. Decision (icon and word), time, mode, HTTP status.
2. **What happened**: server `messages`. **Action taken**: server `action`.
3. Who: user ID, role, session reference, "Session revoked" if true.
4. Call chain: numbered list from `call_chain`. Mark the current step, and "Unusual step" with a warning icon and
   words; show "Expected next: ..." when present.
5. Evidence: owner match (Yes / No / Unknown), score to 2 decimals or "Not scored", latency, request ID.
6. Admin actions: **Revoke session**, **Unblock session**, **Unblock user** (each needs a reason and confirmation that
   names the target); **Confirm** and **Mark false positive** (note: "Recorded only. Does not allow or train.").

Hide session actions when there is no session reference, user actions when there is no user ID.

### Access table
Header: table version, **Upload specification** (.json, .yaml, max 1 MB), **Approve selected (n)**, count of
unapproved rows. After upload show "Added n, changed n, removed n".

Columns: select, Operation, Roles, Sensitivity, ID fields, Previous step, Limit per min, Status ("Approved",
"Needs approval", "New", "Changed", "Removed": icon and word), **Edit**.

Edit is an inline form with **Save** and **Cancel**: roles (checkboxes), sensitivity, ID fields (type, location, name),
creates, previous step, admin may access any object, rate limit. `flow` and `public` are read-only. Checking
"admin may access any object", adding a role, removing an ID field, lowering sensitivity, raising the rate limit,
clearing or changing "creates", or clearing or changing the previous step shows "This weakens protection for this operation." and asks to
confirm. A 409 keeps the input and says "Someone else changed this table. Check the latest version, then save again."

### Mode switch and learning badge
- Mode is a two-option radio group, **Alert** and **Block**, with the current one checked. Every change needs a dialog:
  - To Block: "Matching requests will be refused for all users of {company}." Disabled while `all_approved` is false,
    with "Approve every access rule first." A 409 shows the same text.
  - To Alert: "Detections will be logged but forwarded. Only token, one-time code limit, coupon,
    payment, manual revoke or lock, bad request and check-failure protections still refuse requests."
- Alert banner: "Alert mode: access, rate and ID guessing detections are forwarded, not blocked."
- Show the new mode only after the server confirms it.
- Learning badge: "Model: not trained", "Model: training", "Model: ready" (icon and word). It opens a small panel with
  trained time, data hash, counts per role and **Train** (admin, disabled while training).

### Audit
Read-only table: Time, Actor, Action, Target, Detail. **Load older**. No edit or delete.

## 3. Tokens
| Token | Value | Use |
|---|---|---|
| --bg / --surface | #F6F7F9 / #FFFFFF | page / cards, tables, drawer |
| --text / --muted | #16202A / #52606D | body / secondary |
| --line | #D5DAE1 | dividers |
| --input-line | #6B7785 | form control borders |
| --primary | #1F4FBF | buttons, links, focus ring |
| --allow | #1B6E3C on #E6F4EA | Allowed: check in circle |
| --flag | #8A5300 on #FFF2D6 | Flagged: flag |
| --would | #5B3FA8 on #EFEAFB | Would block: eye |
| --block | #B3261E on #FCE8E6 | Blocked: barred circle |
| --revoke | #FFFFFF on #7A1C16 | Session revoked: broken link |
| --changed-bg | #E4E9F0 with --text | Access table "Changed" status |

Access table status tags (`.status-*`) use these tokens only, never separate hex values.

- Font: `system-ui, "Segoe UI", sans-serif`; IDs and operations `ui-monospace, Consolas, monospace`.
- Sizes: 13 (table), 14 (body), 18 (section), 22 (page). Weights: 400 body; 500 tags, table headers, field labels,
  warnings and the current tab; 600 headings, brand and counts only. No other weights.
- Spacing: 4, 8, 12, 16, 24, 32. Card grid gap equals card spacing (16). Radius 6; status tags 4. Controls at least
  32px high. One shadow, on drawer and dialogs.
- Numbers (counts, table cells) use tabular figures so columns line up.
- Chart segments use the text colour of each decision (revoke uses its background), 1px white separators, stacked in
  the fixed order of the legend.
- Errors: one banner with **Retry** on every screen. Lost connection: neutral status banner, not an alert.

### 3.1 Visual direction
- Product: a gateway console that shows allowed and blocked API calls and flags business-logic abuse for admins.
- Character: exact, quiet, watchful.
- World: a network operations room. Neutral ink and paper tones, no hue on surfaces.
- Moments: the stacked decision timeline is the one rich moment. Each segment is one decision.
- Signature: status shown as a small icon and word, never colour alone.
- Chrome stays neutral. Colour marks a decision or a rule status; the primary blue marks actions and focus.

## 4. Reason messages
The sentence shown is the server's (`common/reasons.py`, the single source; do not copy it into the UI). The dashboard
adds the short label for table cells and the next step for the drawer. Unknown code: show the code as text.

| Code | Plain message | Short label | What to check |
|---|---|---|---|
| BAD_REQUEST | The request was malformed or ambiguous. | Bad request | Check the calling client; repeats may be probing. |
| UNKNOWN_ROUTE | This route is not in the API specification. | Unknown route | Upload the current specification, or treat as probing. |
| RULE_NOT_APPROVED | This operation is not approved for your company yet. | Not approved | Review and approve the operation in the access table. |
| TOKEN_MISSING | No login token was sent. | No token | Confirm the client sends its token. |
| TOKEN_INVALID | The login token is forged, expired or not valid for this API. | Invalid token | Repeats may mean forging or token reuse. |
| SESSION_REVOKED | This session was revoked. | Revoked session | See the earlier revoke in Audit. |
| USER_LOCKED | This user is temporarily locked. | User locked | Review the user's events before unblocking. |
| RATE_LIMITED | Too many requests. | Rate limit | Check for automation by this user. |
| ROLE_DENIED | This role may not call this operation. | Role denied | Review for privilege escalation. |
| FORBIDDEN_FIELD | The request tried to set a protected field such as role or owner. | Protected field | Review for privilege escalation. |
| NOT_OWNER | The object belongs to another user. | Not owner | Possible BOLA/IDOR; review the call chain. |
| OTHER_COMPANY | The object is owned by another company. | Other company | Cross-company attempt; consider revoking the session. |
| UNKNOWN_OWNER | The owner of this object is not known. | Unknown owner | Check whether an ownership import is needed. |
| RESPONSE_LEAK | The response contained another user's object and was withheld. | Response withheld | The backend returned foreign data; fix that operation. |
| ID_ENUMERATION | Many object IDs were guessed. | ID guessing | Review the user and keep the session revoked. |
| OTP_LOCKED | Too many attempts. | Login or code attempts | Possible brute force on this account. |
| OTP_REQUEST_FLOOD | Too many code requests. | Code flood | Check for automated code requests. |
| COUPON_REUSED | This coupon was already used. | Coupon reuse | Parallel attempts suggest scripting. |
| PAYMENT_MISSING | No verified payment exists for this order. | No payment | Possible checkout skip. |
| PAYMENT_INVALID | The payment does not match the order or was already used. | Payment mismatch | Compare order and payment records. |
| WEBHOOK_BAD_SIGNATURE | The payment notification signature is wrong. | Bad webhook signature | Check the sender and the webhook secret setup. |
| WEBHOOK_REPLAY | The payment notification was already delivered. | Webhook replay | Check for provider retries or replay. |
| SEQUENCE_UNUSUAL | The order of calls is unusual for this role. | Unusual sequence | Compare the call chain with the expected step. |
| SEQUENCE_LOOP | One operation was repeated far more than normal. | Repeated calls | Check for a script or a retry loop. |
| CHECK_FAILED | A safety check could not run, so the request was refused. | Check failed | System fault: check gateway and Redis health. |

In alert mode a `would_block` event prefixes the drawer with "Forwarded in alert mode. Block mode would have refused it."
An `allow` event with no reason shows "No issue found."

## 5. Empty, loading and error states
| View | Loading (first load only) | Empty | Error |
|---|---|---|---|
| Timeline, counts | Skeleton cards and rows | "No events in the last 60 minutes." With filters: "No events match." and **Clear** | "Could not load events." **Retry** |
| Drawer | "Loading event..." | 404: "Event not found." | "Could not load this event." **Retry** |
| Access table | Skeleton rows | "No rules yet. Upload an OpenAPI specification." | "Could not load the access table." **Retry**. Bad upload: "Specification rejected: {error}. The current table is unchanged." |
| Learning | "Model: checking" | "Not trained yet." | "Model: unknown" |
| Mode | Disabled, "Mode: checking" | none | "Mode: unknown", disabled |
| Audit | Skeleton rows | "No audit entries yet." | "Could not load the audit log." **Retry** |

- Failed refresh: keep the last data and show "Connection lost. Showing data from {time}." Never show zeros or
  "all clear" for data that failed to load.
- Failed write: keep the input, show "Not saved: {reason}", and never show success early. 403: "Admin role required."

## 6. Accessibility and keyboard
- Every status is icon plus word; icons are `aria-hidden`. Colour is never the only signal. Text contrast 4.5:1 or
  better, controls and focus ring 3:1.
- Native `button`, `a`, `input`, `select`, `table` (with `th scope`). Skip link to content. Visible 2px focus ring.
- Each event row has a real button in the Time cell that opens the drawer; clicking the row does the same.
- Drawer and dialogs: modal, labelled, focus moves in and is trapped, Esc closes, focus returns to the opener.
  Destructive dialogs focus **Cancel** first.
- Tab order follows the screen order. No keyboard shortcuts to learn. Refresh never moves focus.
- Announce with `aria-live="polite"`: new-event count, save results, connection loss. Do not announce every refresh.
- The chart has a text summary and the table toggle. Times show local time, full date in the `datetime` attribute.
- No animation when `prefers-reduced-motion` is set.

## 7. Added screens
Sections 1, 5 and 6 apply to all of them. Endpoint shapes go into `contracts.md` with their tickets. Where a section
above conflicts with this one, this one wins. A screen ships only when its API does: no dead navigation.

### Navigation by role
| Role | Navigation |
|---|---|
| viewer, company admin | Timeline, Blocks, Access table, Sharing, Reports, Discovery, Audit |
| API owner | Specification, Access table, Import, Accounts, Audit (platform entries). No company name, mode switch, learning badge or timeline; home is Specification |

The bar may wrap to two lines at 1024px.

### Sign-in steps (#45)
Same 360px card, one step at a time, server decides the next step:
1. Forced password change (first sign-in or reset): setup code and new password twice; show the server's rule on refusal.
2. Enrolment: setup key as selectable monospace text to type into an authenticator app (no third-party QR service),
   then a 6-digit code (`inputmode="numeric"`, `autocomplete="one-time-code"`).
3. Recovery codes: shown once, with "I have saved these codes" before **Continue**.
4. Later sign-ins: code, with **Use a recovery code instead**.

Wrong code: "That code is not valid." Limit: the 429 text of Login. Nothing from these steps is stored in the browser.
The header user name opens **Change password**.

**Step-up.** When a write is refused for a missing fresh code, a dialog "Enter a code to continue" appears, then the
same action is sent once. Cancel leaves the form unchanged with "Not saved: a fresh code is needed."

### Blocks
Two tables: **Revoked sessions** and **Locked users**: User ID, Reason, Since, Until, **Unblock** (reason and
confirmation naming the target). Empty: "Nothing is blocked." Payment or coupon claim **Release** is in the event
drawer, with a reason.

### Sharing (#46)
Company admin only: every `/shares` call, the list included, is refused for other roles. A viewer sees the page title
and "Admin role required", with no table and no request.
Table: Record (type and ID), User ID, Level, Expires, **Withdraw** (confirmation naming record and user). The list
has no reason or creator; those are in Audit. **New share** form: record type, record ID, user's email, level (Read,
or Read and update), expiry date and time (future, at most one year; sent as unix seconds), reason (200 characters);
all required. There is no delete level. Create and withdraw use the step-up dialog. A 404 on create reads "No such
record or user in your company." A 409 or 503 shows "Not saved: {error}" and reloads the list. Empty: "Nothing is
shared."

### Specification and access table (#47)
- Specification (API owner): upload creates a draft, "Draft only. Nothing changes until you publish." Show added,
  changed and removed operations. **Publish** lists every newly public operation and every removed record check,
  each with its own checkbox, unchecked; the button stays disabled until all are checked.
- Unmapped identifiers: a list above the table, per path ID: choose a record type, add one, or **Not owned**.
  Approval is disabled with "Map every path ID first." while any remain.
- Access table: fields the role may not change are read-only text. API owner edits specification fields; company admin
  edits roles, admin access and rate limit (show the ceiling). Unapproved rows read "Not approved. Refused in block mode."

### Import (API owner, #47)
Users file and owners file, then **Preview** (writes nothing): rows to add, rejected rows with reason. **Import** is
enabled only after a preview of the same files. Existing owners are never overwritten.

### Accounts (API owner, #47)
Table: Username, Company, Role, State. **New account**, **Change role**, **Disable**, **Reset** (forces a new password
and second factor; ends sessions). Each confirms the target name. No role or disable control on your own row.
A new or reset temporary password is shown once.

### Severity and Reports (#55)
- Timeline gets a Severity column and drawer fact: High, Medium or Low as icon plus word.
- Reports: cards with tables: Missing rate limits; Weak endpoints (operation, refused count); Latency and false
  positives; Before and after (labelled "Would block in alert mode" and "Blocked in block mode"). Each card loads and
  fails on its own. Empty: "Not enough events yet." Never fill gaps with estimates.

### Discovery and rule check (#56)
- Discovery: table of suggested rules with their evidence (path parameter, body field, foreign key). The relationship
  graph has an equivalent table, which is the default view. Nothing here approves or publishes.
- Check rules: user, operation, record ID, **Check**. Shows Allow or Deny (icon and word) and the reason, with
  "Simulation. Nothing was changed."
