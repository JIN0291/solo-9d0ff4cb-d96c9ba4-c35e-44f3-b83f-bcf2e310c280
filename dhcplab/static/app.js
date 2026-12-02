// Console client for the DHCP relay lab. Polls /api/state, posts actions.

const state = {
  data: null,
  busy: false,
  onlyDiscard: false,
  delayDrafts: new Map(),
  routedFor: null, // network id -> signature of last rendered selects
  lastMsg: null,
};

const $ = (sel) => document.querySelector(sel);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, body) {
  const opts = { headers: { "Content-Type": "application/json" } };
  if (body !== undefined) {
    opts.method = "POST";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let payload = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }
  if (!res.ok) {
    throw new Error((payload && payload.error) || `HTTP ${res.status}`);
  }
  return payload;
}

function flash(text, kind = "") {
  const el = $("#form-msg");
  el.textContent = text;
  el.className = "form-msg" + (kind ? " " + kind : "");
  clearTimeout(flash._t);
  flash._t = setTimeout(() => {
    el.textContent = "";
    el.className = "form-msg";
  }, 5000);
}

async function refresh() {
  try {
    const data = await api("/api/state");
    state.data = data;
    render(data);
    $("#conn").textContent = "已连接";
    $("#conn").className = "conn on";
  } catch (err) {
    $("#conn").textContent = "连接中断";
    $("#conn").className = "conn off";
  }
}

function render(data) {
  $("#stamp").textContent = "刷新 " + new Date().toLocaleTimeString("zh-CN");
  renderNetChecks(data);
  renderDelays(data);
  renderTopology(data);
  renderRoutes(data);
  renderTransactions(data);
  renderReceived(data);
  renderEvents(data);
}

// ---- network checkboxes (rendered once, preserved selection) -------------
function renderNetChecks(data) {
  const box = $("#net-checks");
  if (box.children.length === data.networks.length) return;
  if (box.dataset.built) return;
  box.dataset.built = "1";
  const html = data.networks
    .map(
      (n, i) => `
      <label class="${i === 0 ? "on" : ""}" data-net="${esc(n.id)}">
        <input type="checkbox" value="${esc(n.id)}" checked>
        ${esc(n.label)} <span class="muted">${esc(n.subnet)}</span>
      </label>`
    )
    .join("");
  box.innerHTML = html;
  box.querySelectorAll("label").forEach((label) => {
    const input = label.querySelector("input");
    input.addEventListener("change", () => {
      label.classList.toggle("on", input.checked);
    });
  });
}

function selectedNets() {
  return [...document.querySelectorAll("#net-checks input:checked")].map((i) => i.value);
}

// ---- delay sliders -------------------------------------------------------
function renderDelays(data) {
  const box = $("#delay-controls");
  if (!box.dataset.built) {
    box.dataset.built = "1";
    box.innerHTML = data.upstreams
      .map(
        (u) => `
        <div class="delay-row" data-up="${esc(u.id)}">
          <div class="meta">
            <b>${esc(u.label)} <span class="muted">UDP ${esc(u.endpoint)}</span></b>
            <span class="val">—</span>
          </div>
          <span></span>
          <input type="range" min="0" max="${data.defaults.max_delay_ms}" step="50">
          <button class="apply mini ghost" type="button">应用</button>
        </div>`
      )
      .join("");
    box.querySelectorAll(".delay-row").forEach((row) => {
      const range = row.querySelector("input");
      const val = row.querySelector(".val");
      const apply = row.querySelector(".apply");
      const uid = row.dataset.up;
      range.addEventListener("input", () => {
        state.delayDrafts.set(uid, Number(range.value));
        val.textContent = `${range.value} ms（待应用）`;
      });
      apply.addEventListener("click", async () => {
        try {
          await api("/api/delay", { upstream: uid, delay_ms: Number(range.value) });
          state.delayDrafts.delete(uid);
          flash(`已把 ${uid} 的应答延迟设为 ${range.value} ms`, "ok");
          refresh();
        } catch (err) {
          flash(err.message, "err");
        }
      });
    });
  }
  box.querySelectorAll(".delay-row").forEach((row) => {
    const u = data.upstreams.find((x) => x.id === row.dataset.up);
    if (!u) return;
    const range = row.querySelector("input");
    const val = row.querySelector(".val");
    const uid = row.dataset.up;
    if (!state.delayDrafts.has(uid)) {
      range.value = u.delay_ms;
      val.textContent = `${u.delay_ms} ms`;
    } else {
      val.textContent = `${range.value} ms（待应用）`;
    }
    range.max = data.defaults.max_delay_ms;
  });
}

// ---- topology ------------------------------------------------------------
function renderTopology(data) {
  const box = $("#topology");
  box.innerHTML = data.networks
    .map((n) => {
      const up = data.upstreams.find((u) => u.id === n.upstream_id) || {};
      const offered = n.received[0];
      const tag = offered
        ? `<span class="tag ok">最近 ${esc(offered.address)}</span>`
        : `<span class="tag">尚无应答</span>`;
      return `
      <div class="net-card">
        <div class="head">
          <div>
            <div class="name">${esc(n.label)}</div>
            <div class="subnet">${esc(n.subnet)} · 中转 ${esc(n.relay_ip)}</div>
          </div>
          ${tag}
        </div>
        <div class="chain">
          <span class="node client" title="${esc(n.client_endpoint)}">终端 · 本网</span>
          <span class="arrow">→</span>
          <span class="node relay" title="${esc(n.relay_endpoint)}">中转 · giaddr ${esc(n.relay_ip)}</span>
          <span class="arrow">→</span>
          <span class="node up" title="${esc(up.endpoint || "")}">${esc(up.label || n.upstream_id)} · ${esc(up.server_ip || "")}</span>
        </div>
        <div class="stats">
          <span>提交 <b>${n.stats.submitted}</b></span>
          <span>应答 <b>${n.stats.offered}</b></span>
          <span>超时 <b>${n.stats.timed_out}</b></span>
          <span>迟丢 <b>${n.stats.late_dropped}</b></span>
        </div>
      </div>`;
    })
    .join("");
}

// ---- route table ---------------------------------------------------------
function renderRoutes(data) {
  const body = $("#routes-body");
  data.networks.forEach((n) => {
    let tr = body.querySelector(`tr[data-net="${n.id}"]`);
    if (!tr) {
      tr = document.createElement("tr");
      tr.dataset.net = n.id;
      tr.innerHTML = `
        <td class="route-name"></td>
        <td class="route-giaddr muted"></td>
        <td class="route-up"></td>
        <td class="route-sel"></td>`;
      body.appendChild(tr);
      const sel = tr.querySelector(".route-sel");
      const select = document.createElement("select");
      select.className = "mini";
      data.upstreams.forEach((u) => {
        const opt = document.createElement("option");
        opt.value = u.id;
        opt.textContent = u.label;
        select.appendChild(opt);
      });
      sel.appendChild(select);
      select.addEventListener("change", async () => {
        try {
          const r = await api("/api/switch", { network: n.id, upstream: select.value });
          flash(
            r.changed
              ? `${n.label} 新请求将发往 ${select.options[select.selectedIndex].text}` +
                  (r.in_flight ? `；进行中 ${r.in_flight} 笔仍由原服务端应答` : "")
              : "未发生变化",
            "ok"
          );
          refresh();
        } catch (err) {
          flash(err.message, "err");
        }
      });
    }
    tr.querySelector(".route-name").textContent = n.label;
    tr.querySelector(".route-giaddr").textContent = `${n.relay_ip} / ${n.relay_endpoint}`;
    tr.querySelector(".route-up").innerHTML =
      `<span class="pill ok">${esc(n.upstream_label)}</span>`;
    tr.querySelector(".route-sel select").value = n.upstream_id;
  });
}

// ---- transactions -----------------------------------------------------
const STATE_TEXT = {
  pending: "进行中",
  offered: "已应答",
  timeout: "已超时",
};

function renderTransactions(data) {
  const body = $("#txn-body");
  $("#txn-count").textContent = data.transactions.length;
  const rows = data.transactions.map((t) => {
    const offer = t.offer;
    let result;
    let pin = "";
    if (offer) {
      result = `
        <span class="pill ${offer.subnet_ok ? "ok" : "warn"}">${esc(offer.yiaddr)}</span>
        <span class="muted">@${esc(offer.upstream_label)} ${offer.latency_ms}ms</span>`;
      if (!offer.subnet_ok) result += ` <span class="pill late">非本网</span>`;
    } else if (t.state === "timeout") {
      result = `<span class="pill timeout">超时无应答</span>`;
    } else {
      result = `<span class="pill pending">等待应答</span>`;
    }
    if (t.sent_to.pinned) {
      pin = `<span class="pin-note">仍由 ${esc(t.sent_to.label)} 应答（当前路由 ${esc(t.route_now.label)}）</span>`;
    } else if (t.sent_to.upstream_id !== t.route_now.upstream_id) {
      pin = `<span class="pin-note">路由已变，本笔仍归 ${esc(t.sent_to.label)}</span>`;
    }
    return `
      <tr class="state-${t.state}">
        <td>${esc(t.id)}<br><span class="muted">${esc(t.batch)}</span></td>
        <td>${esc(t.network_label)}</td>
        <td class="xid">${esc(t.xid_hex)}<br><span class="muted">${esc(t.client_id)}</span></td>
        <td>
          ${esc(t.sent_to.label)}<br>
          <span class="muted">${esc(t.sent_to.endpoint)}</span>
          ${pin}
        </td>
        <td>${result}</td>
        <td class="num">${t.late_discards ? `<span class="pill late">${t.late_discards}</span>` : "—"}</td>
        <td class="num">${t.state === "pending" ? Math.max(0, t.remaining_ms) + " ms" : "—"}</td>
      </tr>`;
  });
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="7" class="muted">还没有请求。点“两网同号发送”开始。</td></tr>`;
  } else {
    body.innerHTML = rows.join("");
  }
}

// ---- per-network received -----------------------------------------------
function renderReceived(data) {
  const box = $("#received");
  box.innerHTML = data.networks
    .map((n) => {
      const rows = n.received
        .map(
          (r) => `
          <div class="rec-row">
            <div>
              <span class="addr">${esc(r.address)}</span>
              <div class="who">${esc(r.txn)} · 来自 ${esc(r.server)}</div>
            </div>
            <span class="pill ${r.subnet_ok ? "ok" : "late"}">${r.subnet_ok ? "本网地址" : "非本网"}</span>
          </div>`
        )
        .join("");
      return `
      <div class="rec-card">
        <h3>
          <span>${esc(n.label)}</span>
          <span class="muted">${esc(n.subnet)}</span>
        </h3>
        <div class="rec-list">${rows || `<div class="muted">暂无应答</div>`}</div>
      </div>`;
    })
    .join("");
}

// ---- events --------------------------------------------------------------
function renderEvents(data) {
  const list = $("#events");
  const filtered = state.onlyDiscard
    ? data.events.filter((e) => e.level === "discard" || e.level === "switch")
    : data.events;
  list.innerHTML = filtered
    .map(
      (e) => `
      <li class="level-${esc(e.level)} kind-${esc(e.kind)}">
        <span class="t">${esc(e.clock)}</span>
        <span class="k">${esc(e.kind)}</span>
        <span class="m">${esc(e.message)}</span>
      </li>`
    )
    .join("");
}

// ---- form ----------------------------------------------------------------
function formPayload() {
  const f = $("#request-form");
  const payload = {
    client_id: f.client_id.value.trim(),
    mac: f.mac.value.trim(),
    timeout_ms: Number(f.timeout_ms.value) || 1500,
  };
  const xid = f.xid.value.trim();
  if (xid) payload.xid = xid;
  return payload;
}

async function send(networks) {
  if (state.busy) return;
  const payload = formPayload();
  if (networks) payload.networks = networks;
  if (!payload.client_id) {
    flash("客户端标识不能为空", "err");
    return;
  }
  state.busy = true;
  $("#send").disabled = true;
  try {
    const r = await api("/api/request", payload);
    flash(`已提交 ${r.txns.length} 笔，xid ${r.xid_hex}`, "ok");
    // Echo the resolved xid back so a follow-up "两网同号" reuses it exactly.
    const f = $("#request-form");
    f.xid.value = r.xid_hex;
    refresh();
  } catch (err) {
    flash(err.message, "err");
  } finally {
    state.busy = false;
    $("#send").disabled = false;
  }
}

$("#request-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const nets = selectedNets();
  if (!nets.length) {
    flash("至少选择一个网络", "err");
    return;
  }
  send(nets);
});

$("#both-btn").addEventListener("click", () => {
  // Both networks, same transaction number and same client identifier.
  send("both");
  document
    .querySelectorAll("#net-checks input")
    .forEach((i) => (i.checked = true));
  document.querySelectorAll("#net-checks label").forEach((l) => (l.classList.add("on")));
});

$("#reset-btn").addEventListener("click", async () => {
  try {
    await api("/api/reset", {});
    state.delayDrafts.clear();
    $("#request-form").xid.value = "";
    flash("已重置", "ok");
    refresh();
  } catch (err) {
    flash(err.message, "err");
  }
});

$("#only-discard").addEventListener("change", (ev) => {
  state.onlyDiscard = ev.target.checked;
  if (state.data) renderEvents(state.data);
});

refresh();
setInterval(refresh, 700);
