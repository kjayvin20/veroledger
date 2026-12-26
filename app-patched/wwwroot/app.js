let token = "";

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("loginBtn").addEventListener("click", login);
  document.getElementById("refreshInvoicesBtn").addEventListener("click", loadMyInvoices);
  document.getElementById("lookupInvoiceBtn").addEventListener("click", lookupInvoice);
  document.getElementById("searchProductsBtn").addEventListener("click", searchProducts);
  document.getElementById("submitTicketBtn").addEventListener("click", submitTicket);
  document.getElementById("runPingBtn").addEventListener("click", runPing);
  document.getElementById("loadUsersBtn").addEventListener("click", loadUsers);
});

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  try { return { status: res.status, data: JSON.parse(text) }; }
  catch { return { status: res.status, data: text }; }
}

async function login() {
  const res = await api("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({
      username: document.getElementById("username").value,
      password: document.getElementById("password").value
    })
  });
  if (res.status !== 200) {
    const err = document.getElementById("loginError");
    err.classList.remove("hidden");
    err.textContent = JSON.stringify(res.data, null, 2);
    return;
  }
  // Keep JWT in memory only (avoid localStorage XSS exposure)
  token = res.data.token;
  document.getElementById("sessionBadge").textContent = `${res.data.user.username} (${res.data.user.role})`;
  document.getElementById("loginCard").classList.add("hidden");
  document.getElementById("dashboard").classList.remove("hidden");
  loadMyInvoices();
  loadTickets();
}

async function loadMyInvoices() {
  const res = await api("/api/invoices");
  document.getElementById("myInvoicesOut").textContent = JSON.stringify(res.data, null, 2);
}

async function lookupInvoice() {
  const id = document.getElementById("invoiceId").value;
  const res = await api(`/api/invoices/${id}`);
  document.getElementById("invoiceDetailOut").textContent = JSON.stringify(res.data, null, 2);
}

async function searchProducts() {
  const q = encodeURIComponent(document.getElementById("searchQuery").value);
  const res = await api(`/api/products/search?q=${q}`);
  document.getElementById("searchOut").textContent = JSON.stringify(res.data, null, 2);
}

async function submitTicket() {
  await api("/api/tickets", {
    method: "POST",
    body: JSON.stringify({
      subject: document.getElementById("ticketSubject").value,
      message: document.getElementById("ticketMessage").value
    })
  });
  document.getElementById("ticketSubject").value = "";
  document.getElementById("ticketMessage").value = "";
  loadTickets();
}

function decodeEntities(str) {
  const textarea = document.createElement("textarea");
  textarea.innerHTML = str;
  return textarea.value;
}

async function loadTickets() {
  const res = await api("/api/tickets");
  const feed = document.getElementById("ticketFeed");
  feed.replaceChildren();

  for (const t of res.data) {
    const wrapper = document.createElement("div");
    wrapper.className = "ticket";

    const strong = document.createElement("strong");
    strong.textContent = decodeEntities(t.subject);

    const author = document.createElement("small");
    author.textContent = ` (${decodeEntities(t.author)})`;

    const body = document.createElement("div");
    body.textContent = decodeEntities(t.message);

    wrapper.append(strong, author, body);
    feed.appendChild(wrapper);
  }
}

async function runPing() {
  const host = document.getElementById("pingHost").value;
  const res = await api("/api/admin/ping", { method: "POST", body: JSON.stringify({ host }) });
  document.getElementById("adminOut").textContent = JSON.stringify(res.data, null, 2);
}

async function loadUsers() {
  const res = await api("/api/admin/users");
  document.getElementById("adminOut").textContent = JSON.stringify(res.data, null, 2);
}
