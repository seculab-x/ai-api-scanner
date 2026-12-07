"use strict";

const errorBox = document.querySelector("#error");
const loginForm = document.querySelector("#login-form");
const actionHeaders = { "X-VulnBank-Action": "session" };
const formatMoney = new Intl.NumberFormat("ko-KR");
const formatTime = new Intl.DateTimeFormat("ko-KR", {
  timeZone: "Asia/Seoul", dateStyle: "medium", timeStyle: "short",
});
const money = (value) => formatMoney.format(value) + "원";

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

async function api(path, options) {
  const response = await fetch("/api" + path, options);
  const payload = await response.json();
  if (!response.ok) {
    if (!loginForm && response.status === 401) {
      window.location.replace("/login?expired=1");
    }
    throw new Error(payload.error.message);
  }
  return payload.data;
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function panel(title, body) {
  const node = element("section", undefined, "panel");
  node.append(element("h2", title), body);
  return node;
}

function link(text, path) {
  const node = element("a", text);
  node.href = path;
  return node;
}

function table(headers, rows) {
  if (!rows.length) return element("p", "표시할 내역이 없습니다.");
  const wrapper = element("div", undefined, "table-wrap");
  const node = element("table");
  const heading = node.createTHead().insertRow();
  for (const header of headers) {
    const cell = element("th", header);
    cell.scope = "col";
    heading.append(cell);
  }
  const body = node.createTBody();
  for (const row of rows) {
    const line = body.insertRow();
    for (const value of row) line.insertCell().textContent = value;
  }
  wrapper.append(node);
  return wrapper;
}

function details(fields) {
  const list = element("dl");
  for (const [label, value] of fields) {
    list.append(element("dt", label), element("dd", value));
  }
  return list;
}

function transactionTable(rows) {
  return table(["거래 일시 (한국 시간)", "거래 유형", "거래 내용", "입금", "출금", "거래 후 잔액"],
    rows.map((row) => [
      formatTime.format(new Date(row.at)), row.type, row.description,
      row.amount > 0 ? money(row.amount) : "—",
      row.amount < 0 ? money(-row.amount) : "—",
      money(row.balance),
    ]));
}

async function renderDashboard() {
  const content = document.querySelector("#content");
  const heading = document.querySelector("#heading");
  const user = await api("/profile");
  document.querySelector("#user-name").textContent = user.name + " 님";
  document.querySelector("#admin-link").hidden = user.role !== "admin";

  const path = window.location.pathname;
  const sectionPath = path.startsWith("/accounts/") ? "/accounts" : path;
  for (const item of document.querySelectorAll("nav a")) {
    if (item.pathname === sectionPath) item.setAttribute("aria-current", "page");
  }

  if (path === "/") {
    heading.textContent = user.name + " 님, 안녕하세요.";
    const [accounts, rows] = await Promise.all([api("/accounts"), api("/transactions")]);
    const cards = element("div", undefined, "cards");
    const total = accounts.reduce((sum, account) => sum + account.balance, 0);
    cards.append(
      panel("총 보유 잔액", element("p", money(total), "metric")),
      panel("보유 계좌", element("p", accounts.length + "개", "metric")),
    );
    const actions = element("p");
    actions.append(link("계좌 조회", "/accounts"), document.createTextNode(" · "), link("전체 거래 내역", "/transactions"));
    content.append(cards, panel("주요 서비스", actions), panel("최근 거래 내역", transactionTable(rows.slice(0, 5))));
  } else if (path === "/profile") {
    heading.textContent = "내 정보";
    content.append(panel("사용자 정보", details([
      ["이름", user.name], ["사용자 ID", user.id],
      ["권한", user.role === "admin" ? "관리자" : "일반 사용자"], ["소속", user.branch],
    ])));
  } else if (path === "/accounts") {
    heading.textContent = "계좌 조회";
    const accounts = await api("/accounts");
    const cards = element("div", undefined, "cards");
    for (const account of accounts) {
      const body = element("div");
      body.append(element("p", account.number), element("p", money(account.balance), "metric"),
        link("계좌 상세 보기", "/accounts/" + encodeURIComponent(account.id)));
      cards.append(panel(account.type + " 계좌", body));
    }
    content.append(accounts.length ? cards : panel("보유 계좌", element("p", "보유 계좌가 없습니다.")));
  } else if (path.startsWith("/accounts/")) {
    heading.textContent = "계좌 상세";
    const id = path.slice("/accounts/".length);
    const account = await api("/accounts/" + id);
    const rows = await api("/transactions?account_id=" + encodeURIComponent(account.id));
    content.append(panel("계좌 정보", details([
      ["계좌번호", account.number], ["계좌 소유자", account.owner_name],
      ["계좌 유형", account.type], ["잔액", money(account.balance)],
    ])), panel("계좌별 거래 내역", transactionTable(rows)));
  } else if (path === "/transactions") {
    heading.textContent = "거래 내역";
    content.append(panel("전체 거래", transactionTable(await api("/transactions"))));
  } else if (path === "/admin") {
    heading.textContent = "관리자";
    const [users, stats] = await Promise.all([api("/admin/users"), api("/admin/stats")]);
    const cards = element("div", undefined, "cards");
    cards.append(
      panel("전체 사용자", element("p", stats.user_count + "명", "metric")),
      panel("전체 계좌", element("p", stats.account_count + "개", "metric")),
      panel("전체 거래", element("p", stats.transaction_count + "건", "metric")),
      panel("전체 잔액", element("p", money(stats.total_balance), "metric")),
    );
    const rows = users.map((entry) => [
      entry.id, entry.name, entry.role === "admin" ? "관리자" : "일반 사용자", entry.account_count + "개",
    ]);
    content.append(cards, panel("사용자별 계좌 현황", table(["아이디", "이름", "권한", "보유 계좌"], rows)));
  }
}

if (loginForm) {
  if (new URLSearchParams(location.search).has("expired")) {
    showError("세션이 만료되었습니다. 다시 로그인해 주세요.");
  }
  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = loginForm.querySelector("button");
    errorBox.hidden = true;
    button.disabled = true;
    try {
      await api("/session", {
        method: "POST",
        headers: { ...actionHeaders, "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(loginForm))),
      });
      location.replace("/");
    } catch (error) {
      showError(error instanceof TypeError ? "서버에 연결할 수 없습니다." : error.message);
      loginForm.elements.password.value = "";
    } finally {
      button.disabled = false;
    }
  });
} else {
  const logout = document.querySelector("#logout");
  logout.addEventListener("click", async () => {
    logout.disabled = true;
    try {
      await api("/session", { method: "DELETE", headers: actionHeaders });
      location.replace("/login");
    } catch {
      showError("로그아웃 요청에 실패했습니다. 다시 시도해 주세요.");
      logout.disabled = false;
    }
  });
  renderDashboard().catch((error) => showError(
    error instanceof TypeError ? "서버에 연결할 수 없습니다." : error.message,
  ));
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) location.reload();
  });
}
