// Console client for the DHCP relay lab. Polls /api/state, posts actions.

const state = {
  data: null,
  busy: false,
  onlyDiscard: false,
  delayDrafts: new Map(),
  probeDelayDrafts: new Map(),
  routedFor: null, // network id -> signature of last rendered selects
  probeSel: { network: "", txn: "", target: "" },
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
  renderProbeForm(data);
  renderProbeDelays(data);
  renderProbes(data);
  renderEvents(data);
}

function probeFlash(text, kind = "") {
  const el = $("#probe-msg");
  el.textContent = text;
  el.className = "form-msg" + (kind ? " " + kind : "");
  clearTimeout(probeFlash._t);
  probeFlash._t = setTimeout(() => {
    el.textContent = "";
    el.className = "form-msg";
  }, 6000);
}

// Reachability: same L2 test the terminal runs with OFFER yiaddr + mask.
function sameSubnet(ip, yiaddr, mask) {
  const toInt = (s) => s.split(".").reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
  const m = toInt(mask);
  return (toInt(ip) & m) === (toInt(yiaddr) & m);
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

// ---- reachability probe form ---------------------------------------------
function offeredTxns(data, netId) {
  return data.transactions
    .filter((t) => t.network === netId && t.offer)
    .sort((a, b) => (b.created_ms || 0) - (a.created_ms || 0));
}

function renderProbeForm(data) {
  const netSel = $("#probe-network");
  const txnSel = $("#probe-txn");
  const tgtSel = $("#probe-target");
  const timeout = $("#probe-timeout");
  timeout.max = data.defaults.probe_max_timeout_ms;
  if (!timeout.value) timeout.value = data.defaults.probe_timeout_ms;

  // Preserve current selections across the 700ms polling re-render.
  const prevNet = state.probeSel.network || netSel.value || data.networks[0]?.id || "";
  if (netSel.options.length !== data.networks.length || netSel.dataset.built !== "1") {
    netSel.dataset.built = "1";
    netSel.innerHTML = data.networks
      .map((n) => `<option value="${esc(n.id)}">${esc(n.label)} · ${esc(n.subnet)}</option>`)
      .join("");
  }
  const netId = data.networks.some((n) => n.id === prevNet)
    ? prevNet
    : data.networks[0]?.id || "";
  netSel.value = netId;
  state.probeSel.network = netId;
  const net = data.networks.find((n) => n.id === netId);

  const offers = offeredTxns(data, netId);
  const prevTxn = state.probeSel.txn;
  txnSel.innerHTML = offers.length
    ? offers
        .map(
          (t) =>
            `<option value="${esc(t.id)}">${esc(t.id)} · ${esc(t.offer.yiaddr)} / ${esc(
              t.offer.subnet_mask
            )} · 网关 ${esc((t.offer.router && t.offer.router[0]) || "无")}</option>`
        )
        .join("")
    : `<option value="">（本网暂无已收到的 OFFER）</option>`;
  if (offers.some((t) => t.id === prevTxn)) txnSel.value = prevTxn;
  else txnSel.selectedIndex = 0;
  state.probeSel.txn = txnSel.value;

  const prevTgt = state.probeSel.target;
  tgtSel.innerHTML = (net?.targets || [])
    .map(
      (t) =>
        `<option value="${esc(t.id)}">${esc(t.label)} · ${esc(t.test_ip)}（标记 ${esc(
          t.marker
        )}）</option>`
    )
    .join("");
  if ((net?.targets || []).some((t) => t.id === prevTgt)) tgtSel.value = prevTgt;
  else tgtSel.selectedIndex = 0;
  state.probeSel.target = tgtSel.value;

  updateProbeDecision(data);
}

function updateProbeDecision(data) {
  const box = $("#probe-decision");
  const netId = $("#probe-network").value;
  const txnId = $("#probe-txn").value;
  const targetId = $("#probe-target").value;
  const net = data.networks.find((n) => n.id === netId);
  const txn = data.transactions.find((t) => t.id === txnId && t.offer);
  const target = net?.targets.find((t) => t.id === targetId);
  if (!net || !txn || !target) {
    box.className = "decision warn";
    box.textContent = "请先在本网取得一笔 DHCP OFFER，再发起探测。";
    return;
  }
  const offer = txn.offer;
  const direct = sameSubnet(target.test_ip, offer.yiaddr, offer.subnet_mask);
  const gw = offer.router && offer.router[0];
  if (direct) {
    box.className = "decision ok";
    box.textContent =
      `同子网（直连）：${offer.yiaddr} & ${offer.subnet_mask} 与目标 ${target.test_ip} 同网段，` +
      "二层直连回显样例，不经过网关。";
  } else {
    const match = gw === net.gateway_ip;
    box.className = match ? "decision" : "decision warn";
    box.textContent =
      `跨网：目标 ${target.test_ip} 不在 ${offer.yiaddr}/${offer.subnet_mask} 网段。` +
      (match
        ? `OFFER 网关 ${gw} = 本网演练网关 ${net.gateway_ip}，由该网关转发探测。`
        : `OFFER 下发网关 ${gw || "（空）"} ≠ 本网演练网关 ${net.gateway_ip}，网关不会代转 → 网关不可用。`);
  }
}

function renderProbeDelays(data) {
  const box = $("#probe-delay-controls");
  if (box.dataset.built !== "1") {
    box.dataset.built = "1";
    const rows = data.networks.flatMap((n) =>
      n.targets.map((t) => ({ n, t }))
    );
    box.innerHTML = rows
      .map(
        ({ n, t }) => `
        <div class="probe-delay-row" data-net="${esc(n.id)}" data-target="${esc(t.id)}">
          <div class="meta">
            <b>${esc(n.label)} · ${esc(t.label)} <span class="muted">${esc(t.test_ip)}</span></b>
            <span class="val">—</span>
          </div>
          <input type="range" min="0" max="${data.defaults.probe_max_delay_ms}" step="20">
          <button class="apply mini ghost" type="button">应用</button>
        </div>`
      )
      .join("");
    box.querySelectorAll(".probe-delay-row").forEach((row) => {
      const range = row.querySelector("input");
      const val = row.querySelector(".val");
      const apply = row.querySelector(".apply");
      const key = `${row.dataset.net}/${row.dataset.target}`;
      range.addEventListener("input", () => {
        state.probeDelayDrafts.set(key, Number(range.value));
        val.textContent = `${range.value} ms（待应用）`;
      });
      apply.addEventListener("click", async () => {
        try {
          await api("/api/probe/delay", {
            network: row.dataset.net,
            target: row.dataset.target,
            delay_ms: Number(range.value),
          });
          state.probeDelayDrafts.delete(key);
          probeFlash(`已设置回显延迟 ${range.value} ms`, "ok");
          refresh();
        } catch (err) {
          probeFlash(err.message, "err");
        }
      });
    });
  }
  box.querySelectorAll(".probe-delay-row").forEach((row) => {
    const n = data.networks.find((x) => x.id === row.dataset.net);
    const t = n?.targets.find((x) => x.id === row.dataset.target);
    if (!t) return;
    const range = row.querySelector("input");
    const val = row.querySelector(".val");
    const key = `${n.id}/${t.id}`;
    range.max = data.defaults.probe_max_delay_ms;
    if (!state.probeDelayDrafts.has(key)) {
      range.value = t.delay_ms;
      val.textContent = `${t.delay_ms} ms`;
    } else {
      val.textContent = `${range.value} ms（待应用）`;
    }
  });
}

const PROBE_STATE_TEXT = {
  pending: "探测中",
  success: "成功",
  timeout: "回显超时",
  gateway_unavailable: "网关不可用",
};

function renderProbes(data) {
  const body = $("#probe-body");
  $("#probe-count").textContent = data.probes.length;
  if (!data.probes.length) {
    body.innerHTML = `<tr><td colspan="8" class="muted">还没有探测。选一笔 OFFER 和一个目标后点“发起探测”。</td></tr>`;
    return;
  }
  body.innerHTML = data.probes
    .map((p) => {
      const net = data.networks.find((n) => n.id === p.network);
      const target = net?.targets.find((t) => t.id === p.target_id);
      let result;
      if (p.state === "success") {
        result = `<span class="pill ok">成功 ${esc(p.latency_ms)}ms</span>
          <div class="marker-tag">标记 ${esc(p.reply_marker || "")}</div>`;
      } else if (p.state === "timeout") {
        result = `<span class="pill timeout">回显超时</span>`;
      } else if (p.state === "gateway_unavailable") {
        result = `<span class="pill gw">网关不可用</span>
          <div class="muted" style="max-width:220px">${esc(p.gateway_reason || "")}</div>`;
      } else {
        result = `<span class="pill pending">探测中… 剩 ${p.remaining_ms}ms</span>`;
      }
      const scopePill =
        p.scope === "direct"
          ? `<span class="pill scope-direct">直连</span>`
          : `<span class="pill scope-cross">跨网</span>`;
      const path = (p.path || [])
        .map(
          (h) =>
            `<li class="hop-${esc(h.hop)}"><span class="hop">${esc(h.hop)}</span><span>${esc(
              h.label
            )}</span></li>`
        )
        .join("");
      const retry =
        p.state === "timeout"
          ? `<button class="mini primary retry-btn" data-probe="${esc(p.id)}">立即重试</button>`
          : (p.retry_children && p.retry_children.length
              ? `<span class="muted">已重试 → ${esc(p.retry_children.join(", "))}</span>`
              : "—");
      const late = p.late_discards
        ? `<div class="pill late">迟到丢弃 ${p.late_discards}</div>`
        : "";
      return `
      <tr class="state-${esc(p.state)}">
        <td>${esc(p.id)}${p.retry_of ? `<br><span class="muted">重试自 ${esc(p.retry_of)}</span>` : ""}</td>
        <td>${esc(p.network_label)}</td>
        <td class="xid">${esc(p.offer_ip)}<br><span class="muted">/ ${esc(p.subnet_mask)}</span><div class="muted">网关 ${esc(p.offer_gateway || "无")}</div></td>
        <td>${esc(p.target_label)}<br><span class="muted">${esc(p.target_ip)}</span></td>
        <td>${scopePill}</td>
        <td>${result}${late}</td>
        <td><ul class="path-list">${path}</ul></td>
        <td>${retry}</td>
      </tr>`;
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

// ---- reachability probe actions ------------------------------------------
["#probe-network", "#probe-txn", "#probe-target"].forEach((sel) => {
  $(sel).addEventListener("change", () => {
    state.probeSel.network = $("#probe-network").value;
    state.probeSel.txn = $("#probe-txn").value;
    state.probeSel.target = $("#probe-target").value;
    if (state.data) updateProbeDecision(state.data);
  });
});

$("#probe-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const payload = {
    network: $("#probe-network").value,
    txn: $("#probe-txn").value,
    target: $("#probe-target").value,
    timeout_ms: Number($("#probe-timeout").value) || 800,
  };
  if (!payload.txn) {
    probeFlash("请先选择一笔已收到的 OFFER", "err");
    return;
  }
  $("#probe-send").disabled = true;
  try {
    const r = await api("/api/probe", payload);
    probeFlash(`已发起探测 ${r.probe}（${r.state === "gateway_unavailable" ? "网关不可用" : "进行中"}）`, "ok");
    refresh();
  } catch (err) {
    probeFlash(err.message, "err");
  } finally {
    $("#probe-send").disabled = false;
  }
});

$("#probe-body").addEventListener("click", async (ev) => {
  const btn = ev.target.closest(".retry-btn");
  if (!btn) return;
  btn.disabled = true;
  try {
    const r = await api("/api/probe/retry", { probe: btn.dataset.probe });
    probeFlash(`已立即重试：新探测 ${r.probe}（旧笔迟到回显将被丢弃）`, "ok");
    refresh();
  } catch (err) {
    probeFlash(err.message, "err");
    btn.disabled = false;
  }
});

refresh();
setInterval(refresh, 700);
