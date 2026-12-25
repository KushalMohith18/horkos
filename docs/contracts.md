# Horkos contracts

Frozen interfaces. Change only by agreement, in its own commit. Python sources of truth: `common/`.

## 1. Ports and services
| Service | In compose | Published | Holds |
|---|---|---|---|
| gateway | gateway:8000 | 127.0.0.1:8080 | JWT public key, gateway HMAC, webhook HMAC, signals HMAC |
| admin + dashboard | admin:8000 | 127.0.0.1:8081 | dashboard users, PostgreSQL |
| demo_api | demo_api:8000 | none | JWT private key, gateway HMAC |
| payment_fake | payment_fake:8000 | none | webhook HMAC |
| redis | redis:6379 | none | password, AOF, noeviction |

Host ports can be overridden with `HORKOS_GATEWAY_PORT` and `HORKOS_DASHBOARD_PORT` (scripts should honour them).

## 2. Env vars and secret files
| Var | Default | Used by |
|---|---|---|
| HORKOS_SECRETS_DIR | /run/horkos | all |
| REDIS_HOST / REDIS_PORT | redis / 6379 | gateway, admin |
| UPSTREAM_URL | http://demo_api:8000 | gateway |
| HORKOS_CHECK_TIMEOUT_MS | 50 | gateway |
| HORKOS_TRUSTED_PROXY_HOPS | 0 (proxies in front; each must append to X-Forwarded-For) | gateway |
| PGHOST / PGPORT / PGDATABASE | postgres / 5432 / horkos | admin, migrate |
| DASHBOARD_DIR | dashboard/dist | admin |
| PAYMENT_URL | http://payment_fake:8000 | demo_api |
| DEMO_TEST_ENDPOINTS | 0 (compose: 1) | demo_api |
| WEBHOOK_URL | http://gateway:8000/webhooks/payment | payment_fake |

Secret files are generated once into `./secrets/<service>/` (gitignored). Host scripts read `secrets/client/`:
`demo_users.json` ({email: password}), `test_key`, `dashboard_users.json` ([{username, company, role, password}]).
`alert_hmac` (generated, record_writer only) signs alert webhooks: `X-Horkos-Alert-Timestamp` and `X-Horkos-Alert-Signature` = hex HMAC-SHA256(alert_hmac, ts + "." + body). `secrets/record_writer/alert_destinations` is written by the operator, never generated: JSON {company: https URL}; a missing or bad file turns alerts off. Only `record_writer` joins the non-internal `alerts` network, so it is the only service that can reach these URLs; `edge` and the internal services stay off it. Alert body: event_id, ts, severity, decision, reasons, operation, status only.

## 3. Seed data (`common/seed.py`)
- Companies: `acme`, `globex`. Per company: customers `c1`, `c2`; admins `a1`, `a2`.
  User ID `u-acme-c1`, email `c1@acme.test`.
- Customer n (acme c1, c2, globex c1, c2 = 0..3): orders `ord-{1001+2n}`, `ord-{1002+2n}`; invoices `inv-{2001+2n}`,
  `inv-{2002+2n}`; account `acc-{3001+n}`; card `card-{4001+n}`.
- Products `p-1`..`p-6` (shared). Coupons `WELCOME10`, `FEST20`, one use per user.
- IDs are unique per type across companies and match `[A-Za-z0-9_-]{1,64}`.

## 4. Demo API (through the gateway)
The backend requires a valid gateway signature, verifies the token again and scopes by token company and user.
Another user's or company's object is 404. Bodies are JSON only.

Public
| Endpoint | Request -> response |
|---|---|
| GET /products, GET /products/{product_id} | -> {items:[{id,name,price}]} / item |
| POST /auth/login | {email,password} -> {challenge_id, expires_in:300} |
| POST /auth/otp | {challenge_id, code (6 digits)} -> {access_token, token_type:"bearer", expires_in:1800} |
| POST /auth/otp/resend | {challenge_id} -> {challenge_id} |
| POST /webhooks/payment | see below |

Any logged-in role (customers and admins act on their own objects here)
| Endpoint | Request -> response |
|---|---|
| GET /me; PATCH /me {name}; PUT /me/address {address} | -> {id,email,name,role,company,address} |
| GET /me/cards | -> {items:[{id,last4}]} |
| GET, PATCH /users/{user_id}/profile | {name?,address?} -> {id,name,address} |
| GET /orders | -> {items:[{id,status,total}]} |
| POST /orders | {items:[{product_id,qty}]} -> 201 {id,status:"created",total} |
| GET /orders/{order_id}; PATCH {items} (only "created") | -> {id,owner,status,items,total} |
| DELETE /orders/{order_id} (not "confirmed") | -> 204 |
| GET /orders/{order_id}/export | -> {order, invoice_id or null} |
| POST /orders/{order_id}/share | {email (same company)} -> {sent:true}; grants no access |
| GET /invoices, /invoices/{invoice_id} | -> {items:[..]} / {id,order_id,amount} |
| GET /accounts, /accounts/{account_id} | -> {items:[..]} / {id,balance} |
| POST /coupons/apply | {order_id,code} -> {order_id,total,discount} |
| POST /checkout | {order_id} -> {payment_id,order_id,amount} |
| POST /payments/{payment_id}/pay | {simulate?} -> {payment_id, webhook_statuses:[int]} |
| POST /orders/{order_id}/confirm | {payment_id} -> {id,status:"confirmed",invoice_id} |

Admin role (own company only)
GET /admin/orders; POST /admin/orders/{order_id}/refund; GET /admin/users;
PATCH /admin/users/{user_id}/role {role}; POST /admin/coupons {code,percent}.

Test only (`DEMO_TEST_ENDPOINTS=1`; never outside the demo)
- GET /test/otp/{challenge_id} with header `X-Test-Key` -> {code}. So scripts can log in.
- DELIBERATELY FLAWED, no owner, company or role check in the backend (only the gateway can stop abuse):
  GET, PATCH, DELETE /test/flawed/orders/{order_id}; GET /test/flawed/admin/users.
  The access table treats them like the real ones (object ref `order`; `admin/users` is role admin).

Payment flow: checkout -> pay -> demo_api calls payment_fake `POST /charges` {payment_id,order_id,amount,simulate?}
(header `X-Api-Key`) -> payment_fake calls the webhook through the gateway before replying -> confirm.
`simulate`: `wrong_amount`, `wrong_order`, `repeat` (two deliveries), `bad_signature`.

Webhook: body {event_id,payment_id,order_id,amount,status:"succeeded"}; headers `X-Payment-Timestamp`,
`X-Payment-Signature` = hex HMAC-SHA256(webhook_hmac, ts + "." + raw body). 30 s window.

## 5. JWT
RS256 only. Claims, all required: `iss`="horkos-demo-api", `aud`="horkos-demo", `iat`, `exp`, `sub` (user ID),
`company`, `role` ("customer"|"admin"), `sid`, `jti`. Header `Authorization: Bearer <token>`. No refresh token.

## 6. Gateway to backend (`common/signing.py`)
- `X-Horkos-Timestamp`: unix seconds. Window 30 s.
- `X-Horkos-Signature`: hex HMAC-SHA256(gateway_hmac, join("\n", ts, METHOD, raw path, raw query,
  Authorization value or "", hex sha256(body), X-Horkos-Grant value or "")).
- `X-Horkos-Grant`: set by the gateway only, when an explicit grant allowed the record the route addresses: JSON
  {grant_id, company, user, type, id, method, level, expires_at}. A client-sent value is never forwarded. The backend
  applies it only to the named record, caller and method (record GET, order PATCH); otherwise 404.
- `X-Request-Id`: for correlation only, not signed.

Only `Authorization`, `Content-Type`, `Accept`, `X-Test-Key`, `X-Payment-*` are forwarded from the client.
A refused client gets only 401, 403, 429 or 503 with {error, request_id}.

## 7. Reason codes
`common/reasons.py` holds each code and its plain message:
BAD_REQUEST, UNKNOWN_ROUTE, RULE_NOT_APPROVED, TOKEN_MISSING, TOKEN_INVALID, SESSION_REVOKED, USER_LOCKED, RATE_LIMITED, ROLE_DENIED,
FORBIDDEN_FIELD, NOT_OWNER, OTHER_COMPANY, UNKNOWN_OWNER, RESPONSE_LEAK, ID_ENUMERATION, OTP_LOCKED,
OTP_REQUEST_FLOOD, COUPON_REUSED, PAYMENT_MISSING, PAYMENT_INVALID, WEBHOOK_BAD_SIGNATURE, WEBHOOK_REPLAY,
SEQUENCE_UNUSUAL, SEQUENCE_LOOP, CHECK_FAILED, DEVICE_CHANGED.

## 8. Redis keys (`common/keys.py`, build keys only through it)
| Key | Content |
|---|---|
| h:api:demo:routes, routes_version | route table from the specification (public and flow are fixed here) |
| h:api:demo:own:{type}:{id} | hash company, owner |
| h:api:demo:acct:{email digest} | hash company, user_id |
| h:api:demo:user:{user_id} | hash company: the company of a user seen with a verified token (gateway; first write wins) |
| h:api:demo:chal:{challenge_id} | account digest, 10 min |
| h:api:demo:pay_company:{payment_id} | company |
| h:api:demo:otp:{account,challenge,ip,resend,login}:{digest} | counters |
| h:{company}:settings | hash mode (alert or block; the publisher fills a missing mode with the last one an admin chose, else alert, and never overwrites), config_version, device_signals ("1" only when consent is recorded, else off), signals_retention_days (1 to 90, default 7) |
| h:{company}:sig:{user} | HMAC-SHA256 (signals_hmac secret, 32 hex) of last user-agent and coarse network (IPv4 /16, IPv6 /48), TTL = signals_retention_days; advisory only, reason DEVICE_CHANGED |
| h:{company}:rules, model | JSON |
| h:{company}:rev:{sid or jti}, lock:{user} | revocations and locks, with expiry |
| h:{company}:rev:{session_ref} | written by risk and admin; the revocation check matches it, so it must match `session_ref(sid)` |
| h:{company}:rl:{user}:{op digest}, risk:{user} | limits and risk |
| h:{company}:revocations:{user} | session revocations in the last hour; an admin user unblock deletes it |
| h:{company}:seq:{user}:{sid}, hist:{user}, objmiss:{user} | history and denied IDs |
| h:{company}:pay:{payment_id} | hash order_id, amount, user, state (created, paid, used) |
| h:{company}:coupon:{code digest}:{user} | reserved or committed |
| h:{company}:grant:{type}:{id}:{user} | explicit share on one record, hash company, user, level (read or update), expires_at, grant_id; absent means no grant; withdraw deletes it; expiry also set as key TTL |
| h:{company}:shadow:... | alert-mode consequences (`keys.shadow`) |
| h:admin:sess:{token hash} | dashboard session, 8 h absolute, 30 min idle |
| h:admin:login:{user, ip or mfa}:{digest} | login attempts per minute; `mfa` counts wrong codes for 15 min |
| h:admin:pending:{token hash} | sign-in waiting for its second factor, 5 min |
| h:events | stream, field `e` = event JSON; the admin writer trims what it has stored |

## 9. Event record (`common/events.py`)
{kind: decision|outcome, id, ts, request_id, company|null, user_id, role, session_ref, operation (template or
"UNKNOWN"), status, decision: allow|flag|would_block|block|revoke, reasons:[code], score, mode: alert|block,
latency_ms, snapshot:{recent_ops, expected_next, unusual_step, unusual_index, owner_match, grant_id, object_id}}; unusual_step is set only when the score is above the model's low threshold, unusual_index is its position in recent_ops; object_id is "type:id" of an object the ownership check refused, recorded only for IDs the caller sent (never one read from a response); grant_id is the ID of the grant that satisfied the ownership check, null when none was used; a grant never covers DELETE, export or share operations

A `decision` is appended before forwarding; the `outcome` with the same `id` carries status, latency and the final
decision. A refused request has a single `decision`. `company: null` events appear in no dashboard.
Never stored: tokens, OTPs, passwords, emails, bodies, raw paths.

## 10. Access table (`common/rules.py`)
```json
{"operation":"GET /orders/{order_id}","method":"GET","path":"/orders/{order_id}","public":false,"flow":null,
 "roles":["customer","admin"],"sensitivity":"normal",
 "object_refs":[{"type":"order","location":"path","name":"order_id"}],"creates":null,"prev_step":null,
 "admin_any_object":false,"rate_limit_per_min":120,"approved":false}
```
- `sensitivity`: public_read, normal, sensitive (default). `location`: path, query, body, response (`items[].id`).
- `flow`: login, otp, otp_resend, coupon, checkout, payment_webhook, confirm; drafted from the path, or from `x-horkos-flow` on the operation in the specification; not editable.
- `creates`: POST /orders -> order `id`; POST /checkout -> payment `payment_id`; confirm -> invoice `invoice_id`.
- Object types: user, order, invoice, account, card, payment. A company may add types for its own ID names (PUT /identifiers).
- Field ownership when a company row is merged onto the route row (`gateway/app.py` `load_company`):
  - From the company row: `roles`, `admin_any_object`, `approved`, and `rate_limit_per_min` (capped at the route value, never above it).
  - `object_refs`: every route row ref, plus refs only the company row has (its mapped types). A company row adds checks, never drops one.
  - From the route row, always: `public`, `flow`, `creates`, `sensitivity`, `prev_step`, `operation`, `method`, `path`.
  - A missing company row, or one with `approved: false`, refuses a non-public operation with `RULE_NOT_APPROVED`: 403 in block mode, `would_block` in alert mode, where the remaining checks still run on the route row (owners are checked and recorded). A row whose `operation` differs counts as missing. Public operations use the route row.
  - Missing data is never a default. No route table key, no `mode` of `alert` or `block` in the company settings, or no company rules key refuses a protected request with `CHECK_FAILED` 503 in every mode, and it is not forwarded. An empty list is a published table. A safe public read (public `public_read` GET with no object ref) still passes, flagged, while a route table is available. A login request without a token, for a company whose mode or rules are missing, is handled in block mode like one for an unknown account, so the answer does not reveal which accounts exist. The admin service must publish the route table, every company's rules and mode before the gateway can serve signed-in requests.
  - The company-editable list is `common.rules.COMPANY_FIELDS`. A company row may widen `roles` and `admin_any_object` for its own company only, so every write to it is company admin only and audited.
  - Learning: a `would_block` event whose only reason is `RULE_NOT_APPROVED` passed every other check, so it counts as clean.

## 11. Admin API, `/admin/v1` (port 8081, same origin as dashboard, no CORS)
Cookie `__Host-horkos_session` (HttpOnly, Secure, Path=/, SameSite=Strict; 8 h absolute, 30 min idle). A request with
`X-Horkos-Idle: 1` (the dashboard sends it on reads after a minute without input, so polling is not activity) does not
restart the idle time. A session is
void once the account's session version changes (password change, reset) or the account is removed or its company or
role changes. Pending sign-in cookie `__Host-horkos_pending` (5 min, valid only on the sign-in endpoints).
Password, setup code, TOTP secret (encrypted) and session version are kept in the admin database, never in Redis.
Operator reset: `python -m admin.reset_account <username>` forces a new password and a new second factor.
Every response carries `Cache-Control: no-store` and HSTS. A write whose `Origin` host differs from `Host` is 403
(extra CSRF layer only) and written to the service log, not to a company audit log (once per address and minute). Limits, per username and client address with a higher ceiling per username: password 5 and 30
a minute (and 30 a minute per address); wrong codes 10 and 30 in 15 min. The first refusal of a window and every
refused step-up are audited.
Writes need header `X-CSRF-Token`. Password alone gives no data access: a session needs a second factor. Company and role come only from the server session; a foreign ID is 404; viewer write is 403;
no session is 401. Times are unix seconds. Errors: {error}.

| Endpoint | Request -> response |
|---|---|
| POST /auth/login | {username,password} -> 202 {next:"password"/"enroll"/"verify"} + pending cookie |
| POST /auth/password | pending, first sign-in or after reset: {new_password, setup_code} -> {next:"enroll"}. Signed in (fresh code): {current_password, new_password} -> 204, every session ends. Password: 12+ characters, not the username or the old one (422) |
| POST /auth/mfa/enroll | pending, after the password change -> {secret, otpauth_uri} (secret shown once) |
| POST /auth/mfa/enroll/confirm | {code} -> {username,company,role,csrf_token,recovery_codes} (10 codes, shown once); session cookie |
| POST /auth/mfa/verify | {code} or {recovery_code} -> {username,company,role,csrf_token}; session cookie. 5 wrong = sign-in dropped |
| POST /auth/step-up | {code} or {recovery_code} -> 204; sets fresh mfa time (5 min). A wrong code is 401 and ends the session. So does a second step-up sent while one is being checked. Every write listed in decision D13 uses `require_step_up` (403 "fresh code required"); a test fails for a new admin write that neither uses it nor is listed as exempt |
| POST /auth/logout; GET /auth/me | 204; same body as verify |
| GET /summary?minutes=60 | {mode (alert, block, or null when none is published), learning, totals:{allow,flag,would_block,block,revoke}, open_incidents} |
| GET /timeline?minutes=60&bucket=10 | {buckets:[{ts,allow,flag,would_block,block,revoke}]} |
| GET /events?decision=&user=&before=&limit=50&group=true | {items:[{id,ts,user_id,role,operation,decision,reasons,messages,object_id,status,count,severity}], next}; `decision=refused` is block, revoke and would_block; `group=false` returns one item per event; messages has one sentence per known reason code, in order; `next` is an opaque string, pass it back as `before`; severity is high, medium or low, derived from decision and reasons (admin/severity.py) |
| GET /events/{id} | event record + {severity, object_id, messages:[text], action, call_chain:[op], session_revoked} |
| POST /events/{id}/feedback | {verdict:"false_positive"/"confirmed"} -> 204 (admin) |
| GET /discovery | {suggestions:[{operation,evidence:[{source,...}]}], graph}: drafted rules and the relationship graph of the caller's company only (any signed-in company user); reads only, nothing changes |
| POST /discovery/scan | multipart `file` (JSON scan, max 1 MB, Content-Length required) -> same shape as GET /discovery; company admin with step-up; the scan is not stored, no rule changes, audited as discovery.scan |
| GET /blocks | {revoked_sessions:[{session_ref,user_id,reason,since,until}], locked_users:[{user_id,reason,since,until}]}: the company's unlifted, unexpired revocations and locks (viewer and admin; API owner denied). `?history=true` returns the newest 100 of each, lifted and expired included, with lifted_at and created_by |
| POST /claims/{id}/release | {reason} -> 204: company admin with step-up, audited as claim.release in the same commit as the change; claimed -> released only. Unknown or foreign id is 404; settled (final) or already released is 409. Limit: release only a stuck attempt (backend outcome unknown or 5xx), and only after checking the backend. An early release lets a second request take the claim; the first request's settle then matches nothing, so a successful use can stay reusable |
| POST /sessions/{session_ref}/revoke, /unblock; POST /users/{user_id}/unblock | {reason} -> 204 (admin) |
| POST /specs | API owner with a fresh code only (company admins get 403, audited as auth.role_refused). Multipart `file` (max 1 MB, local $ref only, string keys, no YAML aliases) -> 200 {added:[],changed:[],removed:[],version:int}. Stores the draft in `route_table.draft_spec` and bumps `draft_version`; no gateway key, company row or rule changes. Route fields are compared with the published routes. A repeated path parameter -> 422. No Content-Length or a chunked body -> 411; a declared body over 1 MB + 64 KB -> 413 |
| POST /specs/publish | API owner with a fresh code only (company admin 403, audited). {version:int, confirm:[string]} -> 200 {published:true,version}. Applies the draft to every company in one database transaction, then sends it to the gateway; audited spec.publish per company. Refusals change nothing and are audited as spec.publish.refused in the service log: 409 when there is no draft or `version` is not the draft's (so a second publish of the same draft is 409); 422 when `confirm` misses a line of the computed list, or a public path ID has no mapping (`map these public path IDs...`). The computed list: each newly public operation (new, or private to public) as its operation string; `removed: <operation>` for each removed operation and for each surviving operation that loses or retypes a record check, in the published routes or in what a company enforces (its approved row, else its draft). A failure after the commit returns 503 and the next sweep sends the state again |
| GET /access-rules | {version, items:[row + {id:int, change}]} |
| PATCH /access-rules/{id} | {version, roles?, admin_any_object?, rate_limit_per_min?} -> row; company admin only, audited; 422 for any other field or a rate limit above the route value; 409 if stale |
| POST /access-rules/approve | {version, ids:[int]} -> {applied:bool}; 422, audited, nothing applied, while a non-public row has a path ID with no ownership check and no unowned mark |
| GET /identifiers?company= | {path_ids:[{operation,name}], fields:[{operation,location,name}], names:[{name,type}]}: path IDs still unmapped, unmatched query and body `*_id` fields, the company's mappings (type null = unowned). Company admins and viewers read their own company (the query is ignored). API owner: `company` required (known company, else 422) with a fresh code (403 without); audited as identifier.read in that company's log, counts and names not included. For the API owner, path IDs and fields are read from the pending draft when one exists (the names publish refuses), else from the published specification |
| PUT /identifiers/{name} | {company, type} or {company, unowned:true}, exactly one of type or unowned; company is required, a known company name (else 422) and only accepted here -> {name,type}. API owner with a fresh code (company admins get 403). Its rows, log and publish use that company; audited as identifier.map with the API owner as actor; built-in ID names are 422. Changed rows need approval again. Owners of an added type come only from the API owner import, so until then its records are refused (UNKNOWN_OWNER) |
| GET /accounts | API owner with a fresh code (step-up) -> {items:[{username,company,role,disabled}]}. Company admins and viewers get 403 |
| POST /accounts | {username, company (null for api_owner), role: admin\|viewer\|api_owner} -> 201 {username,company,role,setup_code}, shown once. The setup code is also the first password, which must be changed at once. 409 if the name is taken. Audited as account.created |
| PATCH /accounts/{username} | {role} -> {username,company,role}. API owner with a fresh code. Nobody changes their own role (403). Ends the account's sessions. Audited as account.role_changed |
| POST /accounts/{username}/disable | API owner with a fresh code -> 204. Ends the account's sessions; sign-in then fails with the usual 401. Nobody disables their own account (403). Audited as account.disabled |
| POST /accounts/{username}/reset | API owner with a fresh code -> 200 {username,setup_code}, setup code shown once. The setup code is also the temporary password: the old password stops working at once, the account must change the password with the setup code, then enrol a new second factor. Ends the account's sessions. Audited as account.reset |
| POST /ownership/import?dry_run=1 | {objects:[{type,id,owner,company}], accounts:[{email,user_id,company}]} -> 200 {imported:int, rejected:[{row,reason}]}. API owner with a fresh code only (company admins 403, audited as auth.role_refused, nothing written). Each row names its own company. A row is rejected for an unknown company, an owner not known for that company (seeded, in this import's accounts, or recorded from a verified token), a record or email that already has a mapping, or a repeat in the same request. Existing mappings are never overwritten. dry_run=1 reports the same result and writes nothing, including Redis and the audit log. Otherwise each company named gets one audit entry, ownership.import, with counts only (no emails). Dashboard import files: CSV, UTF-8, comma-separated, LF or CRLF, max 1 MB, one header row, standard quoted fields (commas and doubled quotes inside quotes; no line breaks inside a field; a stray or unclosed quote refuses the file). Users file header `email,user_id,company`; owners file header `type,id,owner,company`; extra columns are ignored and column order is free; blank lines are skipped; every data row needs the same number of values as the header; each file needs at least one data row |
| GET /shares | {items:[{id,type,record_id,user_id,level,expires_at}]} live explicit grants of the company (company admin) |
| POST /shares | {type,id,email (same company),level: read/update,reason (required, 200 max),expires_at (unix seconds, required, future)} -> 201 {id,type,record_id,user_id,level,expires_at}; type must be `order` (the only type with an end-to-end grant route; others 422, audited as share.create.refused, nothing written); a record or grantee of another company is 404; writes the gateway grant key (section 8); company admin with step-up, audited as share.create before it takes effect |
| DELETE /shares/{id} | -> 204; removes the grant key, so the next request is refused; company admin with step-up, audited as share.withdraw; another company's id is 404 |
| GET /learning; POST /learning/train | {status:"not_trained"/"training"/"ready", trained_at, data_hash, counts} |
| GET /settings; PUT /settings/mode | {mode (alert, block, or null when none is published), all_approved}; {mode} -> same; block with unapproved rows is 409 |
| PUT /settings/signals | {device_signals: bool, signals_retention_days: int 1..90} -> 200 {device_signals, signals_retention_days}; company admin with step-up, audited as settings.signals before it takes effect; out of range is 422 |
| GET /insights?minutes=1440 (1..10080) | {window_minutes, operations:[{operation,refused}] (refused = block + revoke, ranked), latency:{count,p50_ms,p95_ms} (nulls without outcome latency), false_positives (events whose latest feedback verdict is false_positive), before_after:{before:{mode:"alert",refused,label}\|null, after:{mode:"block",refused,label}\|null}}. Any company user; company from the session only; stored events and feedback only |
| GET /audit?before=&limit=50&gateway=true | {items:[{ts,actor,action,target,detail}], next}; `gateway=false` leaves out the gateway's request.block and session.auto_revoke entries (they stay in the chain) |
| GET /rate-limits/missing | {items:[operation]} (later) |

Repeated denials of one kind by one user in the same clock minute are grouped (`count`), e.g. ID enumeration. All event strings are
attacker-influenced: render as text only.

## 12. Check interface
See `gateway/checks/__init__.py` and `gateway/context.py`. Pipeline order: hygiene, route, token, revocation, risk,
role, ownership, otp, payment, coupon, sequence. A check that raises or times out fails closed (503); only a public
`public_read` GET with no object ref passes, flagged. Alert mode turns blocks into `would_block`, except
`always=True` (bad request, token, one-time code limits, coupon and payment checks, manual revoke or lock, check failure).
Payment refusals are enforced because the backend does not check payment state (BRD FR-15).
Unknown company (no token, unknown account) is treated as block mode. This includes anonymous requests with no
known account: they are block mode even though FR-05 would allow alert mode (PM decision, issue #2).

## 13. ASGI middleware (`integrations/asgi.py`, issue #60)
Import: `from integrations.asgi import Gate`; `Gate(app, redis=..., public_key=..., hmac_key=...)` wraps any ASGI app.
The gateway's own checks run in process; the wrapped app is the gateway's upstream, so after-checks see its real status and body.
The app is called only on a forward. Identity comes only from the verified bearer token.

| Case | Response | Event |
|---|---|---|
| Gateway verdict (401, 403, 429, 503, 400) | gateway's status and JSON body | gateway decision (and outcome) |
| Body over 64 KB (`hygiene.MAX_BODY`) | 413 `{"error":"payload too large"}` | decision, status 413, BAD_REQUEST, mode block |
| Duplicate request header | 400 `{"error":"duplicate header"}` | decision, status 400, BAD_REQUEST, mode block |
| Path with `%`, `\`, `//`, `/./`, `/../` (decoded path) | 400 `{"error":"bad path"}` | decision, status 400, BAD_REQUEST, mode block |
| `#` in the raw query | 400 `{"error":"bad query"}` | decision, status 400, BAD_REQUEST, mode block |
| App raises before its response starts | upstream 500 with no detail (the gateway's after-checks run on it) | gateway decision and outcome |
| App raises after its response started, or gateway raises (no answer) | 503 `{"error":"unavailable"}` | decision, status 503, CHECK_FAILED, mode block |
| websocket | close code 1008, nothing forwarded | none |
| Other ASGI scope types | RuntimeError (fail closed) | none |

Every JSON body carries `request_id`, which is also returned in `x-request-id`. Only these headers are returned to the client
from the gateway: `content-type`, `x-request-id`. The app receives only the gateway's forward allow-list
(`gateway/app.py` FORWARD_HEADERS), so it does not see other request headers.
Limits: request body buffered up to 64 KB; the app must not be reachable except through this middleware.

## 14. Envoy ext_authz adapter (`integrations/envoy_ext_authz.py`, issue #60)
Second gateway: Envoy with `ext_authz` over HTTP (`http_service`). Import: `from integrations.envoy_ext_authz import create_app`;
`create_app(redis=..., public_key=..., hmac_key=...)` returns an ASGI app. It wraps `integrations.asgi.Gate` (section 13), so the
same gateway checks run in process. The stub upstream answers 200 with an empty body.
Envoy sends the method, path and headers of each client request. Envoy allows the request only on a 200; any other status is
returned to the client with the gateway's JSON body.

| Case | Result to Envoy | Event |
|---|---|---|
| Gateway allows | 200, empty body | gateway decision and outcome |
| Gateway verdict (401, 403, 429, 503, 400) | gateway's status and JSON body | gateway decision |
| Body over 64 KB, duplicate header, bad path, `#` in the query | 413 or 400 with the section 13 body | decision, mode block |
| Gateway or adapter raises, or times out | 503 `{"error":"unavailable"}` | decision, CHECK_FAILED |
| Websocket or other non-HTTP scope | close 1008 or RuntimeError (as section 13) | none |
| Any method other than GET, HEAD or OPTIONS (POST, PUT, PATCH, DELETE, ...); any request with a nonzero `content-length` or a `transfer-encoding` header | 403 `{"error":"request method or body not allowed on this path"}` | decision, status 403, BAD_REQUEST, mode block; gateway not run |
| Route with a response object ref (`location: response`), any caller including the owner | 403 (RESPONSE_LEAK) | gateway decision |

This path serves GET, HEAD and OPTIONS only. The refusal runs before the gateway, so a body can never be forwarded after a 200.
The body-header check is a backstop, not a guarantee: the adapter cannot see the client's body length, GET included.
Routes with body object refs or body-based checks must not be exposed through this adapter.
Identity comes only from the verified bearer token. Client identity and tenant headers are never trusted.
Envoy must set `failure_mode_allow: false` (the default), so an unreachable adapter denies.
Envoy must not send request bodies (`with_request_body` unset). Body-based checks (OTP, payment signature, coupon, body
object refs) cannot judge a body on this path, so they must stay on the Gate path (section 13).
Response object refs fail closed here: the stub upstream answers an empty 200, which the response check cannot verify, so
the owner is refused too. Routes with response object refs are not served by this adapter.
Response checks cannot run on this path: there is no upstream response to judge, so after-checks see an empty 200.
Truncated bodies: the Gate reads up to 64 KB (section 13). A larger body answers 413 before the gateway runs; the gateway
never judges or forwards a truncated body.
Only `content-type` and `x-request-id` are returned to Envoy. The adapter must not be reachable except from Envoy.
