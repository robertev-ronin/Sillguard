"use strict";
const $ = (q) => document.querySelector(q);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (ch) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        ch
      ],
  );
const paths = {
  blocks: "M12 3 3 7v5q0 5 9 9 9-4 9-9V7ZM12 8v5m0 3h.1",
  folder: "M3 6h7l2 2h9v11H3Z",
  scan: "M4 8V4h4m8 0h4v4M4 16v4h4m8 0h4v-4M3 12h18",
  shield: "M12 3 4 6v6c0 4 4 7 8 9 4-2 8-5 8-9V6ZM9 12l2 2 4-4",
  pulse: "M2 12h5l3-8 4 16 3-8h5",
  review: "M8 5H5v16h14V5h-3M9 3h6v4H9ZM9 14l2 2 4-5",
  sun: "M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
  moon: "M20 14A9 9 0 0 1 10 3a9 9 0 1 0 10 11Z",
  app: "M3 4h18v16H3ZM3 9h18M7 6.5h.1m3 0h.1",
  service: "M4 4h16v6H4ZM4 14h16v6H4ZM7 7h.2M7 17h.2",
  file: "M3 6h7l2 2h9v11H3Z",
  network:
    "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM3 12h18M12 3q-8 9 0 18 8-9 0-18",
  ipc: "M2 7h17l-4-4m7 14H5l4 4",
  registry: "M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h7v7h-7Z",
  process: "M4 5h16v14H4ZM8 9l3 3-3 3m5 0h3",
  edit: "M4 20l1-5L17 3l4 4L9 19Zm10-14 4 4",
  close: "M6 6l12 12M6 18 18 6",
  plus: "M5 12h14M12 5v14",
  down: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  code: "M7 7l-5 5 5 5m10-10 5 5-5 5M14 3l-4 18",
  search: "M16 10a6 6 0 1 1-12 0 6 6 0 1 1 12 0Zm-1 5 6 6",
  lock: "M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0v3",
  arrow: "M4 12h16m-6-6 6 6-6 6",
};
const icon = (k) =>
  `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[k]}"/></svg>`;
const btn = (id, text, symbol, cls = "") =>
  `<button data-action="${id}" class="${cls}">${symbol ? icon(symbol) : ""}${esc(text)}</button>`;
const list = [
  ["scan", "Inventory"],
  ["shield", "Permissions"],
  ["pulse", "Learning"],
  ["review", "Review plan"],
  ["blocks", "Windows blocks"],
];
const kinds = {
  folder: ["read", "write", "execute"],
  file: ["read", "write", "execute"],
  network: ["outbound", "inbound"],
  ipc: ["pipe", "rpc", "com", "broker"],
  registry: ["read", "write"],
  process: ["start"],
};
const titles = {
  folder: "Folder",
  file: "File",
  network: "Network",
  ipc: "IPC",
  registry: "Registry",
  process: "Process",
};
let policy,
  plan,
  windowsPlan,
  inventory,
  demo = false,
  evidence = [],
  findings = [],
  report = null,
  tab = 0,
  selected = 0,
  dirty = false;
let pending,
  token = location.hash.slice(1) || sessionStorage.auth;
history.replaceState(null, "", location.pathname);
if (token) sessionStorage.auth = token;
const component = () => policy?.components[selected];
const label = (c) => (c.kind === "app" ? policy.name : c.serviceName);
const resource = (r) =>
  esc(r.target) +
  (r.kind === "network"
    ? `<small>${esc(r.protocol.toUpperCase())} · ${r.port}</small>`
    : "");
const type = (r) =>
  `<span class="kind">${icon(r.kind)}${titles[r.kind]}</span>`;
const badge = (text, cls = "") =>
  `<span class="badge ${cls}">${esc(text)}</span>`;
const message = (text, err = false) => {
  const n = $("#notice");
  n.textContent = text;
  n.hidden = !text;
  n.className = err ? "error" : "";
};
const options = (items, value) =>
  items
    .map(
      (k) =>
        `<option ${value === k ? "selected" : ""} value="${esc(k)}">${esc(k)}</option>`,
    )
    .join("");
const api = async (path, data) => {
  const res = await fetch("/api/" + path, {
    method: "POST",
    headers: { "X-Sillguard": token, "Content-Type": "application/json" },
    body: typeof data === "string" ? data : JSON.stringify(data),
  });
  if (res.status === 403)
    throw Error("Open the current private link from the Sillguard console.");
  const result = await res.json();
  if (!res.ok) throw Error(result.error || "Request failed.");
  return result;
};
async function setPolicy(data, changed = true, reset = false) {
  const next = await api("plan", data);
  const rows = reset ? [] : evidence;
  const results = rows.length
    ? await api("explain", { policy: next.policy, evidence: rows })
    : [];
  if (reset || (policy && policy.id !== next.policy.id)) report = null;
  policy = next.policy;
  plan = next.plan;
  windowsPlan = next.windows;
  dirty = changed;
  evidence = rows;
  findings = results;
  if (reset || !component()) selected = 0;
  render();
}
function modal(title, fields, save, submit = "Save changes") {
  $("#dialogTitle").textContent = title;
  $("#fields").innerHTML = fields;
  $("#submit").textContent = submit;
  $("#formError").textContent = "";
  pending = save;
  $("#dialog").showModal();
}
$("#form").onsubmit = async (e) => {
  e.preventDefault();
  $("#submit").disabled = true;
  try {
    await pending(new FormData(e.target));
    $("#dialog").close();
  } catch (err) {
    $("#formError").textContent = err.message;
  } finally {
    $("#submit").disabled = false;
  }
};
$("#cancel").onclick = () => $("#dialog").close();
function theme(dark) {
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $("#theme").innerHTML =
    icon(dark ? "sun" : "moon") + (dark ? "Light theme" : "Dark theme");
}
theme(matchMedia("(prefers-color-scheme: dark)").matches);
$("#theme").onclick = () =>
  theme(document.documentElement.dataset.theme !== "dark");
function heading(title, description, action = "") {
  return `<div class="heading"><div><h1>${title}</h1><p>${description}</p></div><div class="actions">${action}</div></div>`;
}
function render() {
  $("#session").innerHTML =
    `<i></i>${demo ? "Demo session" : "Local session"}<small>Windows x64 &nbsp; · &nbsp; v0.3</small>`;
  $("#nav").innerHTML = list
    .map(
      ([k, t], i) =>
        `<button data-tab="${i}" ${i === tab ? 'aria-current="page"' : ""}>${icon(k)}${t}</button>`,
    )
    .join("");
  $("#crumb").innerHTML =
    `<span>Workspace</span> &nbsp; / &nbsp; ${list[tab][1]}`;
  $("#download").disabled = !policy;
  $("#download").innerHTML = icon("down") + "Save draft";
  if (tab === 0) {
    inventoryPage();
    return;
  }
  if (!policy) {
    $("#page").innerHTML = heading(
      "Choose an application",
      "Start from a running process or open a policy JSON file.",
      btn("inventory", "Inventory", "scan", "primary"),
    );
    return;
  }
  if (tab === 1) permissions();
  if (tab === 2) learning();
  if (tab === 3) review();
  if (tab === 4) blocks();
}
function inventoryPage() {
  const rows = inventory?.processes || [];
  $("#page").innerHTML =
    heading(
      "Process inventory",
      demo
        ? "Synthetic processes, services and TCP peers."
        : "Inspect running applications without changing them.",
      btn("scan", inventory ? "Refresh" : "Scan this PC", "scan", "primary"),
    ) +
    (inventory
      ? `<div class="metrics">${[
          ["Processes", rows.length],
          ["Active services", rows.reduce((s, r) => s + r.services.length, 0)],
          ["TCP peers", rows.reduce((s, r) => s + r.peers.length, 0)],
        ]
          .map(([k, n]) => `<div><span>${k}</span><strong>${n}</strong></div>`)
          .join("")}</div>
  ${inventory.warnings.map((w) => `<p>${esc(w)}</p>`).join("")}
  <div class="toolbar"><label class="search">${icon("search")}<input id="query" placeholder="Find a process or service" aria-label="Find a process or service"></label>
  <select id="scope" aria-label="Scope"><option>All processes</option><option>With services</option><option>With connections</option></select></div><div id="rows"></div>`
      : `<article class="empty">${icon("scan")}<h2>Start a read-only scan</h2><p>See executable paths, service ownership and established TCP peers. Nothing is saved automatically.</p></article>`);
  if (inventory) {
    $("#query").oninput = filter;
    $("#scope").onchange = filter;
    filter();
  }
  function filter() {
    const q = $("#query").value.toLowerCase(),
      scope = $("#scope").selectedIndex;
    const matches = rows.filter(
      (r) =>
        (!scope || (scope === 1 ? r.services.length : r.peers.length)) &&
        [r.name, r.image, r.pid, ...r.services.map((s) => s.name)]
          .join(" ")
          .toLowerCase()
          .includes(q),
    );
    $("#rows").innerHTML = table(
      ["Process", "PID", "Services", "TCP peers", ""],
      matches.map(
        (
          r,
        ) => `<tr><td><strong>${esc(r.name)}</strong><small>${esc(r.image || "Path unavailable")}</small></td><td>${r.pid}</td>
    <td>${r.services.map((s) => esc(s.name) + (s.shared ? " · shared" : "") + "<small>" + esc(s.account) + "</small>").join("<br>") || "—"}</td><td>${r.peers.map((x) => esc(x.address) + " · " + x.port).join("<br>") || "—"}</td>
    <td>${r.image && !r.services.some((s) => s.shared) ? btn("pick-" + r.pid, r.services.length ? "Attach" : "Select") : ""}</td></tr>`,
      ),
      "No matching processes.",
    );
  }
}
function table(columns, rows, empty) {
  return rows.length
    ? `<div class="table"><table><thead><tr>${columns.map((h) => "<th>" + h + "</th>").join("")}</tr></thead><tbody>${rows
        .map((row) =>
          row.replace(
            /<td(?=[ >])/g,
            (() => {
              let i = 0;
              return () => '<td data-label="' + columns[i++] + '"';
            })(),
          ),
        )
        .join("")}</tbody></table></div>`
    : `<div class="empty">${esc(empty)}</div>`;
}
function permissions() {
  const c = component();
  $("#page").innerHTML =
    heading(
      esc(policy.name) + " " + badge(policy.mode, "audit"),
      `Revision ${policy.revision} &nbsp; · &nbsp; ${policy.components.length} component${policy.components.length !== 1 ? "s" : ""} &nbsp; · &nbsp; ${plan.rules} rules`,
      btn("launch", "Launches", "process") +
        btn("json", "Edit JSON", "code") +
        btn("settings", "Settings", "edit"),
    ) +
    `<div class="components" aria-label="Select a component">${policy.components.map((item, i) => `<button data-component="${i}" class="${i === selected ? "selected" : ""}">${icon(item.kind)}${esc(label(item))}</button>`).join("")}</div>
    <div class="identity"><div class="symbol">${icon(c.kind)}</div><div><strong>${esc(c.image.split("\\").pop())}</strong><small>${esc(c.image)}</small></div><div class="scope"><b>${c.roots.length} install folder${c.roots.length === 1 ? "" : "s"} · ${1 + c.executables.length} known EXEs</b><small>${c.kind === "app" ? "AppContainer" : "Windows service SID"} · ${c.children === "inherit" ? "Children inherit" : "Children blocked"}</small></div>${btn("scope", "Edit scope", "edit")}</div>
    <div class="toolbar"><div><h2>Allowed resources</h2><p>Unlisted requests default to deny in policy evaluation.</p></div>${btn("add", "Add rule", "plus", "primary")}</div>` +
    table(
      ["Type", "Target", "Access", "Expires", ""],
      c.rules.map(
        (r, i) =>
          `<tr><td>${type(r)}</td><td class="path">${resource(r)}</td><td>${badge(r.access)}</td><td>${esc(r.expiresUtc?.slice(0, 10) || "—")}</td><td><div class="actions">${btn("edit-" + i, "Edit", "edit", "quiet")}</div></td></tr>`,
      ),
      "No explicit grants. Add an exact rule or review learning evidence.",
    ) +
    `<div class="footnote">${icon("lock")}<span>Child processes &nbsp; <b>${esc(c.children)}</b></span><span>Extra privileges &nbsp; <b>${c.privileges.length}</b></span>${btn("plan", "Review plan", "arrow", "quiet")}</div>`;
}
function editLaunches() {
  modal(
    "Desktop launches",
    `
  <p>Start menu and desktop links can route through Sillguard after a separate CLI review. Direct EXE starts use the ordinary account unless Windows blocks them.</p>
  <label>Accounts denied direct execution · one SID per line<textarea class="compact" name="blocked" spellcheck="false" placeholder="Optional Windows account SIDs">${esc((policy.denyExecuteFor || []).join("\n"))}</textarea></label>
  <label>Separate launch account SID<input name="runner" spellcheck="false" placeholder="Optional standard account" value="${esc(policy.launchRunnerSid || "")}"></label>
  <p>Denied accounts need a separate runner to use managed shortcuts. Start the listener in the same desktop session. An Explorer prompt also needs Windows failure auditing.</p>
  <p>Only known desktop EXEs can be requested. This draft does not change shortcuts or start a listener.</p>`,
    async (v) => {
      const next = structuredClone(policy);
      const blocked = v
        .get("blocked")
        .split(/\r?\n/)
        .map((x) => x.trim())
        .filter(Boolean);
      const runner = v.get("runner").trim();
      if (blocked.length) next.denyExecuteFor = blocked;
      else delete next.denyExecuteFor;
      if (runner) next.launchRunnerSid = runner;
      else delete next.launchRunnerSid;
      await setPolicy(next);
    },
    "Save to draft",
  );
}
function editScope() {
  const c = component();
  const lines = (v) =>
    v
      .split(/\r?\n/)
      .map((x) => x.trim())
      .filter(Boolean);
  modal(
    "Application scope",
    `
    <p>Windows identity follows the component. A replacement uses the same role on its next managed start.</p>
    <label>Primary executable<input name="image" required value="${esc(c.image)}"></label>
    <label>Install directories · one per line<textarea class="compact" name="roots" required>${esc(c.roots.join("\n"))}</textarea></label>
    <label>Other known executables · one per line<textarea class="compact" name="executables">${esc(c.executables.join("\n"))}</textarea></label>
    ${c.kind === "service" ? `<label>Windows service logon<select name="runAs">${options(["original", "localService", "virtualAccount"], c.runAs || "original")}</select></label><p>WindowsLab only. A virtual account can use the computer’s network credentials. Review before changing the logon.</p>` : ""}
    <label>Child processes<select name="children">${options(["inherit", "deny"], c.children)}</select></label>
    <p>New executables under these directories match this role when started through Sillguard. Ordinary direct starts require separate Windows restrictions.</p>`,
    async (v) => {
      const next = structuredClone(policy);
      Object.assign(next.components[selected], {
        image: v.get("image"),
        roots: lines(v.get("roots")),
        executables: lines(v.get("executables")),
        children: v.get("children"),
      });
      if (c.kind === "service") {
        if (v.get("runAs") === "original")
          delete next.components[selected].runAs;
        else next.components[selected].runAs = v.get("runAs");
      }
      await setPolicy(next);
    },
  );
}
function blocks() {
  const rows = report?.blocks || [];
  const controls =
    btn("loadblocks", "Open report", "file") +
    (demo ? "" : btn("readblocks", "Read last hour", "blocks", "primary"));
  $("#page").innerHTML =
    heading(
      "Windows blocks",
      demo
        ? "Synthetic Windows events for the fictional Atlas suite."
        : "Review failures recorded by Windows for these executable paths.",
      controls,
    ) +
    `<div class="summary">${icon("blocks")}<div><strong>${rows.length} matching failures</strong><p>${esc(policy.name)} · ${report ? "Past " + esc(report.minutes) + " minutes · Revision " + esc(report.revision) : "No report loaded"}</p></div>${badge("Read only", "audit")}</div>
  <div class="toolbar"><h2>Security event log</h2>${btn("policy", "Permissions", "arrow", "quiet")}</div>` +
    table(
      ["UTC / event", "Component", "Windows decision", "Resource or peer", ""],
      rows.map(
        (r, i) => `
    <tr><td><b>${esc(String(r.timeUtc).slice(11, 19))}</b><small>${esc(String(r.timeUtc).slice(0, 10))} · #${esc(r.eventId)}</small></td>
    <td>${esc(r.component)}<small>${esc(r.attribution)}</small></td>
    <td>${badge(r.operation, "warn")}<small>${esc(String(r.image).split("\\").pop())} · PID ${esc(r.processId)}</small></td>
    <td class="path">${esc(r.target)}<small>${r.filterId ? "Filter " + esc(r.filterId) : "Record " + esc(r.recordId)}</small></td><td>${btn("inspect-" + i, "Inspect")}</td></tr>`,
      ),
      "No matching Windows failures in this report. Check log access, auditing and retention.",
    ) +
    `<p class="hint">${report?.truncated ? "Results truncated. Shorten the query window. " : ""}A path match identifies a possible component. The event alone cannot prove its SID or the rule responsible.</p>`;
}
function learning() {
  const missing = findings.filter((f) => f.decision === "deny").length;
  $("#page").innerHTML =
    heading(
      "Learning",
      "Review requests before changing permissions. See Windows blocks for recorded failures.",
      btn("import", "Load evidence", "file") +
        (demo ? "" : btn("learn", "Sample TCP", "pulse", "primary")),
    ) +
    `<div class="summary">${icon("pulse")}<div><strong>${missing} requests need review</strong><p>${esc(policy.name)} &nbsp; · &nbsp; ${findings.reduce((n, f) => n + f.count, 0)} observations &nbsp; · &nbsp; ${findings.length - missing} covered by rules</p></div>${badge("Audit only", "audit")}</div>
  <div class="toolbar"><h2>Observed requests</h2>${btn("policy", "Permissions", "arrow", "quiet")}</div>` +
    table(
      ["Component", "Request", "Target", "Count", "Policy", ""],
      findings.map(
        (f, i) =>
          `<tr><td>${esc(f.component)}</td><td>${type(f.rule)}<small>${esc(f.rule.access)}</small></td><td class="path">${resource(f.rule)}</td><td>${f.count}</td><td>${badge(f.decision === "deny" ? "Denied" : "Allowed", f.decision === "deny" ? "warn" : "ok")}<small>${esc(f.reason)}</small></td><td>${f.reason === "No matching rule" ? btn("suggest-" + i, "Review") : ""}</td></tr>`,
      ),
      "Load an observation JSON array from the CLI or sample one enrolled process.",
    ) +
    '<p class="hint">TCP direction is a working assumption. Verify the peer, direction and purpose before granting access.</p>';
}
function review() {
  $("#page").innerHTML =
    heading(
      "Review plan",
      esc(policy.name) + " &nbsp; · &nbsp; Revision " + policy.revision,
      btn("policy", "Edit permissions", "edit"),
    ) +
    `<div class="summary">${icon("shield")}<div><strong>${policy.mode === "audit" ? "Audit revision only" : plan.canApply ? (policy.mode === "disabled" ? "Remove managed grants" : "Windows folder grants supported") : "Additional Windows setup required"}</strong>
  <p>${policy.mode === "audit" ? "Applying this draft records a policy. It does not restrict a running process." : policy.mode === "disabled" ? "This restores the original Windows permissions." : "Windows applies folder permissions. Use a managed entry point for the AppContainer identity."}</p></div></div>
  <div class="toolbar"><h2>Windows identities</h2></div>
  <article id="identities">
    <p>Managed desktop starts share the AppContainer SID below. Each service has its own Windows identity.</p>
    ${plan.identities.map((role) => `<div class="blocker"><b>${esc(role.id)}</b> · ${role.kind === "app" ? "AppContainer" : "Service"}<br><code>${esc(role.sid || role.identity)}</code><br><small>${esc(role.roots.join(" · "))}${role.runAs ? " · Log on as " + esc(role.runAs) : ""}</small></div>`).join("")}
  </article>
  <div class="toolbar"><h2>Unsupported desktop settings</h2>${badge(plan.blockers.length + " items", plan.blockers.length ? "warn" : "ok")}</div>
  <article>${
    plan.blockers
      .slice(0, 12)
      .map((b) => '<div class="blocker">' + esc(b) + "</div>")
      .join("") || "No unsupported rules."
  }${plan.blockers.length > 12 ? "<p>See CLI plan for the complete list.</p>" : ""}</article>
  <div class="toolbar"><h2>Windows configuration</h2></div>
  <article><b>Service and network settings · WindowsLab</b>
  <p>${windowsPlan.blockers.length ? esc(windowsPlan.blockers.length) + " rules or configuration choices still require review." : "The Windows configuration tool can plan these settings. Test only in a disposable environment."}</p>
  <p>${plan.denyExecuteFor.length ? "Request a Windows execute denial for " + plan.denyExecuteFor.length + " account(s). " + (plan.launchRunnerSid ? "Managed shortcuts require a listener running as " + esc(plan.launchRunnerSid) + "." : "Those accounts cannot use managed shortcuts without a separate runner.") : "Direct starts outside Sillguard can retain ordinary user access."}</p></article>
  <div class="toolbar"><h2>Administrator approval</h2></div>
  <article><p>The digest covers the policy JSON. Replacing an executable keeps the same identity. Check the CLI plan before approving it from an administrator shell.</p>
  <pre>sillguard plan ${esc(policy.id)}.json${plan.canApply ? "\nsillguard apply " + esc(policy.id) + ".json --approve " + esc(plan.digest) : ""}</pre><small>SHA-256 &nbsp; ${esc(plan.digest)}</small></article>`;
}
function editRule(index, proposal) {
  const source = proposal?.rule ||
    component().rules[index] || { kind: "file", access: "read", target: "" };
  const ci = proposal
    ? policy.components.findIndex((c) => c.id === proposal.component)
    : selected;
  if (ci < 0) throw Error("The observation does not belong to this policy.");
  modal(
    proposal ? "Review suggestion" : index < 0 ? "Add rule" : "Edit rule",
    `
    <p>${esc(label(policy.components[ci]))} · Exact targets only</p>
    <div class="pair"><label>Resource<select name="kind" id="kind">${options(Object.keys(kinds), source.kind)}</select></label>
    <label>Access<select name="access" id="access"></select></label></div>
    <label>Target<input name="target" required value="${esc(source.target)}"></label>
    <p id="targetHelp"></p>
    <div class="pair" id="network"><label>Protocol<select name="protocol">${options(["tcp", "udp"], source.protocol)}</select></label>
    <label>Port<input type="number" min="1" max="65535" name="port" value="${source.port || 443}"></label></div>
    <label>Optional expiration in UTC<input name="expires" type="datetime-local" value="${source.expiresUtc ? new Date(source.expiresUtc).toISOString().slice(0, 16) : ""}"></label>
    ${index >= 0 ? '<button type="button" class="remove" id="remove">Remove rule</button>' : ""}`,
    async (values) => {
      const data = Object.fromEntries(values);
      const r = { kind: data.kind, access: data.access, target: data.target };
      if (r.kind === "network") {
        r.protocol = data.protocol;
        r.port = Number(data.port);
      }
      if (data.expires)
        r.expiresUtc = new Date(data.expires + "Z").toISOString();
      const next = structuredClone(policy);
      const rules = next.components[ci].rules;
      if (index >= 0) rules[index] = r;
      else rules.push(r);
      await setPolicy(next);
    },
    index >= 0 ? "Save changes" : "Add to draft",
  );
  const controls = () => {
    const k = $("#kind").value;
    $("#access").innerHTML = options(kinds[k], source.access);
    $("#network").hidden = k !== "network";
    $("#targetHelp").textContent = {
      network:
        "Use one canonical IP address. Check TCP direction independently.",
      file: "Use an absolute path. Exact file rules are for review only.",
      folder:
        "Windows grants access to this directory and inheriting contents. Use a dedicated folder.",
      registry: "Use a hive such as HKCU followed by the exact key.",
      ipc: "Name an exact pipe, interface or broker operation.",
      process: "Use the exact executable path.",
    }[k];
  };
  $("#kind").onchange = controls;
  controls();
  if (index >= 0)
    $("#remove").onclick = async () => {
      const next = structuredClone(policy);
      next.components[ci].rules.splice(index, 1);
      try {
        await setPolicy(next);
        $("#dialog").close();
      } catch (e) {
        $("#formError").textContent = e.message;
      }
    };
}
let loadPolicy = true;
function openFile(isPolicy) {
  loadPolicy = isPolicy;
  $("#file").value = "";
  $("#file").click();
}
$("#file").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    if (file.size > 2_000_000) throw Error("Choose a file below 2 MB.");
    const text = await file.text();
    if (loadPolicy === "blocks") {
      const parsed = JSON.parse(text);
      if (parsed.policyId !== policy.id || !Array.isArray(parsed.blocks))
        throw Error("Choose an events report for this application.");
      report = parsed;
      tab = 4;
      render();
    } else if (loadPolicy) {
      await setPolicy(text, false, true);
      tab = 1;
      render();
    } else {
      const input = JSON.parse(text);
      const rows = await api("explain", { policy, evidence: input });
      findings = rows;
      evidence = input;
      render();
    }
    message("");
  } catch (err) {
    message(err.message, true);
  }
};
$("#open").onclick = () =>
  dirty
    ? modal(
        "Replace unsaved draft?",
        "<p>Opening a policy discards the current draft. Save it first to keep a copy.</p>",
        () => openFile(true),
        "Choose file",
      )
    : openFile(true);
$("#download").onclick = () => {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify(policy, null, 2)], { type: "application/json" }),
  );
  link.download = policy.id + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  dirty = false;
  message("Draft exported. Review the plan before applying it.");
};
window.onbeforeunload = (e) => {
  if (dirty) {
    e.preventDefault();
    e.returnValue = true;
  }
};
document.addEventListener("click", async (e) => {
  const b = e.target.closest("button");
  if (!b || b.disabled) return;
  if (b.dataset.tab) {
    tab = Number(b.dataset.tab);
    message("");
    render();
    return;
  }
  if (b.dataset.component) {
    selected = Number(b.dataset.component);
    render();
    return;
  }
  if (!b.dataset.action) return;
  const [action, n] = b.dataset.action.split("-");
  message("");
  try {
    switch (action) {
      case "inventory":
        tab = 0;
        render();
        break;
      case "policy":
        tab = 1;
        render();
        break;
      case "plan":
        tab = 3;
        render();
        break;
      case "scan":
        b.disabled = true;
        message("Reading process and service information…");
        inventory = demo ? await fixture("inventory") : await api("scan");
        message("");
        render();
        break;
      case "pick": {
        const proc = inventory.processes.find((x) => x.pid === +n),
          service = proc.services[0];
        if (demo) {
          tab = 1;
          selected = inventory.processes.indexOf(proc);
          render();
          break;
        }
        if (service && !policy)
          throw Error(
            "Select the main application before attaching a service.",
          );
        const id = proc.name
          .toLowerCase()
          .replace(/[^a-z0-9-]/g, "-")
          .slice(0, 48);
        modal(
          service ? "Attach service" : "Create audit draft",
          `<p>${esc(proc.image)}</p>
        <label>${service ? "Component" : "Application"} ID<input name="id" required value="${esc(id)}"></label>
        ${service ? "" : '<label><input class="inline-check" type="checkbox" name="discover"> Include sibling executables and related services</label><p>Scan this install folder and subfolders for a proposed grouping. Review before applying.</p>'}
        <p>${service ? "Add " + esc(service.name) + " to " + esc(policy.name) + "." : "Starting a new policy replaces the current draft and evidence."}</p>`,
          async (data) => {
            const key = data.get("id");
            const item = await api(
              (data.has("discover") ? "discover/" : "enroll/") +
                n +
                "/" +
                encodeURIComponent(key),
            );
            if (item.components[0].image !== proc.image)
              throw Error("The process changed. Refresh inventory.");
            if (service) {
              const next = structuredClone(policy);
              next.components.push({
                ...item.components[0],
                kind: "service",
                serviceName: service.name,
                id: key,
              });
              await setPolicy(next);
              selected = next.components.length - 1;
            } else await setPolicy(item, true, true);
            tab = 1;
            render();
          },
          service ? "Attach service" : "Create draft",
        );
        break;
      }
      case "launch":
        editLaunches();
        break;
      case "scope":
        editScope();
        break;
      case "loadblocks":
        openFile("blocks");
        break;
      case "readblocks": {
        b.disabled = true;
        message("Reading the Windows Security log…");
        const source = policy;
        const result = await api("blocks/60", policy);
        if (source === policy) report = result;
        message("");
        render();
        break;
      }
      case "inspect": {
        const item = report.blocks[+n];
        const candidate = item.candidate;
        if (candidate)
          await api("explain", {
            policy,
            evidence: [
              {
                component: item.component,
                rule: candidate,
                source: "Windows Security",
              },
            ],
          });
        modal(
          "Windows event " + item.eventId,
          `<p>${esc(item.timeUtc)} · Record ${esc(item.recordId)}</p><h3>${esc(item.operation)}</h3><pre>${esc(item.image)}\n${esc(item.target)}</pre><p>${esc(item.attribution)}. Confirm which Windows control caused this denial before considering a change. No grant is created automatically.</p>`,
          () => {
            if (candidate)
              setTimeout(
                () =>
                  editRule(-1, { rule: candidate, component: item.component }),
                0,
              );
          },
          candidate ? "Review candidate" : "Close",
        );
        break;
      }
      case "json":
        modal(
          "Edit policy JSON",
          '<label>Draft<textarea spellcheck="false" name="json">' +
            esc(JSON.stringify(policy, null, 2)) +
            "</textarea></label>",
          (v) => setPolicy(v.get("json")),
        );
        break;
      case "settings":
        modal(
          "Policy settings",
          `<label>Application name<input name="name" required value="${esc(policy.name)}"></label>
        <label>Revision<input type="number" name="revision" min="1" required value="${policy.revision}"></label>
        <label>Mode<select name="mode">${options(policy.mode === "disabled" ? ["disabled", "audit", "enforce"] : ["audit", "enforce"], policy.mode)}</select></label>
        <p>Enforce mode requires a supported plan and separate CLI approval.</p>`,
          (v) =>
            setPolicy({
              ...policy,
              name: v.get("name"),
              revision: Number(v.get("revision")),
              mode: v.get("mode"),
            }),
        );
        break;
      case "add":
        editRule(-1);
        break;
      case "edit":
        editRule(+n);
        break;
      case "suggest":
        editRule(-1, findings[+n]);
        break;
      case "import":
        openFile(false);
        break;
      case "learn":
        modal(
          "Sample TCP peers",
          `<label>Component<select name="id">${options(
            policy.components.map((c) => c.id),
            component().id,
          )}</select></label>
        <label>Process ID<input name="pid" type="number" min="1" required></label>
        <label>Duration in seconds<input name="seconds" value="10" type="number" min="1" max="300" required></label>
        <p>Sampling replaces current evidence. The process must match the selected component.</p>`,
          async (v) => {
            $("#formError").textContent = "Sampling…";
            const before = policy;
            const data = await api(
              "learn/" +
                v.get("id") +
                "/" +
                v.get("pid") +
                "/" +
                v.get("seconds"),
              policy,
            );
            if (before !== policy || !$("#dialog").open) return;
            const rows = await api("explain", { policy, evidence: data });
            evidence = data;
            findings = rows;
            render();
            message(
              data.length
                ? "Sample ready for review."
                : "No established TCP peers observed.",
            );
          },
          "Start sampling",
        );
        break;
    }
  } catch (err) {
    message(err.message, true);
  } finally {
    b.disabled = false;
  }
});
const fixture = async (name) => (await fetch("demo/" + name + ".json")).json();
(async () => {
  demo = (await api("info")).demo;
  if (demo) {
    inventory = await fixture("inventory");
    report = await fixture("blocks");
    evidence = await fixture("observations");
    tab = 1;
    await setPolicy(await fixture("policy"), false);
  }
  render();
})().catch((e) => message(e.message, true));
