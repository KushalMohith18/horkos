"use strict";
// The token lives only in this variable: a reload signs you out. Server text is only ever set with textContent.
let token = null;
let challenge = null;
let products = [];

const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

function show(view) {
  for (const id of ["signin", "codestep", "shop"]) $(id).hidden = id !== view;
  $(view).querySelector("input")?.focus();
}

async function call(method, path, body) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (body) headers["Content-Type"] = "application/json";
  let status = 0;
  let data = null;
  try {
    const response = await fetch(path, { method, headers, body: body && JSON.stringify(body), cache: "no-store" });
    status = response.status;
    data = await response.json();
  } catch {
    // no answer, or an answer that is not JSON
  }
  const ok = status >= 200 && status < 300;
  report(method + " " + path, status, ok, data);
  return { ok, status, data };
}

function report(request, status, ok, data) {
  // The gateway refuses with {error, request_id}; the shop behind it answers with {detail}.
  const gateway = Boolean(data && data.error && data.request_id);
  let who = "Allowed";
  if (!status) who = "No answer. Is the stack running?";
  else if (gateway) who = "Refused by the Horkos gateway";
  else if (!ok) who = "Refused by the shop";
  let message = data && (data.error || data.detail);
  if (typeof message !== "string") message = message ? "invalid request" : ok ? "OK" : "";
  if (ok && data && data.id && data.total !== undefined) message = "order " + data.id + ", total " + data.total;

  const item = el("li", "", ok ? "ok" : "refused");
  if (gateway && token && status === 401) message = "session ended by Horkos; sign out and sign in again";
  item.append(el("b", String(status || "-")), el("code", request), el("span", who + (message ? ": " + message : "")));
  if (gateway) item.append(el("small", "Request " + data.request_id));
  $("answers").prepend(item);
  $("noanswers").hidden = true;
}

// One action at a time: a second click while requests are running would blur the results.
let busy = false;
function on(id, event, action) {
  $(id).addEventListener(event, async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    try { await action(); } finally { busy = false; }
  });
}

async function loadProducts() {
  const reply = await call("GET", "/products");
  if (!reply.ok) return;
  products = reply.data.items;
  $("products").replaceChildren(...products.map((product) => {
    const row = el("li", "");
    const button = el("button", "Order one", "quiet");
    button.type = "button";
    button.setAttribute("aria-label", "Order one " + product.name);
    button.addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      try {
        await placeOrder(product.id);
        await loadOrders();
      } finally { busy = false; }
    });
    row.append(el("span", product.name), el("span", String(product.price), "num"), button);
    return row;
  }));
}

function placeOrder(productId) {
  return call("POST", "/orders", { items: [{ product_id: productId, qty: 1 }] });
}

async function loadOrders() {
  const reply = await call("GET", "/orders");
  if (!reply.ok) return;
  const mine = reply.data.items;
  $("orders").replaceChildren(...mine.map((order) => {
    const row = el("li", "");
    row.append(el("code", order.id), el("span", order.status), el("span", String(order.total), "num"));
    return row;
  }));
  if (!mine.length) $("orders").append(el("li", "No orders yet. Order a product above."));
  const own = new Set(mine.map((order) => order.id));
  if (!$("victim").value || own.has($("victim").value)) {
    $("victim").value = ["ord-1001", "ord-1003"].find((id) => !own.has(id)) || "";
  }
}

on("login", "submit", async () => {
  const email = $("email").value.trim();
  const reply = await call("POST", "/auth/login", { email, password: $("password").value });
  if (!reply.ok) return;
  $("password").value = "";
  $("whoami").textContent = email;
  challenge = reply.data.challenge_id;
  // The ID comes from the server and is pasted into a terminal: show it only if it is plain.
  const safe = /^[A-Za-z0-9_-]{1,64}$/.test(challenge) ? challenge : "";
  $("otpcmd").textContent = ".venv/Scripts/python tools/otp_code.py " + safe;
  $("code").value = "";
  show("codestep");
});

on("otp", "submit", async () => {
  const reply = await call("POST", "/auth/otp", { challenge_id: challenge, code: $("code").value });
  if (!reply.ok) return;
  token = reply.data.access_token;
  challenge = null;
  $("victim").value = "";
  show("shop");
  await loadProducts();
  await loadOrders();
});

on("guess", "click", async () => {
  for (let n = 0; n < 7; n++) {
    const reply = await call("POST", "/auth/otp", { challenge_id: challenge, code: String(n).padStart(6, "0") });
    if (reply.ok || reply.status === 429 || !reply.status) break;
  }
});

function signOut() {
  token = challenge = null;
  $("password").value = "";
  $("orders").replaceChildren();
  show("signin");
}
on("signout", "click", signOut);
on("restart", "click", signOut);

on("read", "click", async () => {
  const id = $("victim").value.trim();
  if (/^[A-Za-z0-9_-]+$/.test(id)) await call("GET", "/orders/" + id);
  else $("victim").focus();
});

on("sweep", "click", async () => {
  for (let n = 1001; n <= 1008; n++) await call("GET", "/orders/ord-" + n);
});

on("reuse", "click", async () => {
  const code = $("coupon").value.trim();
  if (!code || !products.length) return;
  for (let n = 0; n < 2; n++) {
    const order = await placeOrder(products[0].id);
    if (!order.ok) break;
    await call("POST", "/coupons/apply", { order_id: order.data.id, code });
  }
  await loadOrders();
});
