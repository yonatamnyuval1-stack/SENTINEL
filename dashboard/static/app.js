const rows = document.getElementById("rows");
const statusLine = document.getElementById("status-line");
const viewTitle = document.getElementById("view-title");
const navItems = Array.from(document.querySelectorAll(".nav-item"));
const panelLogs = document.getElementById("panel-logs");
const panelHoney = document.getElementById("panel-honey");
const honeyMeta = document.getElementById("honey-meta");
const honeyTraps = document.getElementById("honey-traps");
const honeyFillers = document.getElementById("honey-fillers");
const honeyAlerts = document.getElementById("honey-alerts");
const panelPersist = document.getElementById("panel-persistence")
const persistMeta = document.getElementById("persist-meta")
const persistAlerts = document.getElementById("persist-alerts")
const panelProcess = document.getElementById("panel-process")
const processMeta = document.getElementById("process-meta")
const processAlerts = document.getElementById("process-alerts")
const processCorr = document.getElementById("process-corr")
const panelNetwork = document.getElementById("panel-network")
const networkMeta = document.getElementById("network-meta")
const networkAlerts = document.getElementById("network-alerts")
const networkLinked = document.getElementById("network-linked")
const panelControl = document.getElementById("panel-control")
const controlMeta = document.getElementById("control-meta")
const controlAlerts = document.getElementById("control-alerts")
const controlRows = document.getElementById("control-rows");
const controlLog = document.getElementById("control-log");
const incidentMeta = document.getElementById("incident-meta")
const panelIncidents = document.getElementById("panel-incidents")
const incidentList = document.getElementById("incident-list")
const incidentTimeline = document.getElementById("incident-timeline")
const panelFiles = document.getElementById("panel-files")
const filesMeta = document.getElementById("files-meta")
const filesRows = document.getElementById("files-rows")
const filesAlerts = document.getElementById("files-alerts")
const panelPlugins = document.getElementById("panel-plugins")
const pluginsMeta = document.getElementById("plugins-meta")
const pluginsRows = document.getElementById("plugins-rows")
const pluginsAddBtn = document.getElementById("plugins-add-btn")
const pluginsCatalog = document.getElementById("plugins-catalog")
const pluginsCatalogClose = document.getElementById("plugins-catalog-close")
const pluginsCatalogRows = document.getElementById("plugins-catalog-rows")
let addonsData = null;
let pluginsData = null;
let view = "logs"; 
let events = [];
let honey = null;
let persist = null;
let filesData = null;
let processData = null;
let networkData = null;
let controlData = null;
let incidentData = null;
let pickedIncident = null;
function msg(event) {
  return event.message || "";
}

function detail(event) {
  const skip = new Set(["time", "kind", "message"]);
  const parts = [];
  for (const [k, v] of Object.entries(event)) {
    if (skip.has(k)) continue;
    parts.push(k + "=" + v);
  }
  return parts.join(" | ");
}

function fmtTime(value) {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString();
}

function esc(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function visibleEvents() {
  if (view === "heartbeats") {
    return events.filter((e) => e.kind === "heartbeat");
  }
  return events.filter((e) => e.kind !== "heartbeat");
}

function renderFileRows(target, list) {
  if (!list || !list.length) {
    target.innerHTML =
      '<tr><td colspan="3" class="empty">None configured.</td></tr>';
    return;
  }
  target.innerHTML = list
    .map((item) => {
      const flag = item.exists
        ? '<span class="flag-yes">yes</span>'
        : '<span class="flag-no">missing</span>';
      return (
        "<tr>" +
        "<td>" +
        esc(item.name) +
        "</td>" +
        "<td>" +
        flag +
        "</td>" +
        "<td>" +
        esc(item.path) +
        "</td>" +
        "</tr>"
      );
    })
    .join("");
}

function whoWhat(event) {
  const bits = [];
  if (event.user) bits.push("user=" + event.user);
  if (event.process) bits.push("process=" + event.process);
  if (event.access_mask) bits.push("access=" + event.access_mask);
  if (event.source) bits.push("source=" + event.source);
  if (event.path) bits.push("path=" + event.path);
  if (event.dest) bits.push("dest=" + event.dest);
  return bits.join(" | ") || detail(event);
}

function renderHoney() {
  if (!honey || !honey.ok) {
    honeyMeta.textContent =
      honey && honey.error ? honey.error : "honey data unavailable";
    honeyTraps.innerHTML =
      '<tr><td colspan="3" class="empty">:</td></tr>';
    honeyFillers.innerHTML =
      '<tr><td colspan="3" class="empty">:</td></tr>';
    honeyAlerts.innerHTML =
      '<tr><td colspan="3" class="empty">:</td></tr>';
    return;
  }
  const trapOk = (honey.traps || []).filter((t) => t.exists).length;
  const fillOk = (honey.fillers || []).filter((f) => f.exists).length;
  honeyMeta.textContent =
    "decoy: " +
    honey.decoy_root +
    "\n" +
    "folder: " +
    (honey.decoy_exists ? "present" : "missing") +
    " | traps on disk: " +
    trapOk +
    "/" +
    (honey.traps || []).length +
    " | fillers on disk: " +
    fillOk +
    "/" +
    (honey.fillers || []).length;
  renderFileRows(honeyTraps, honey.traps);
  renderFileRows(honeyFillers, honey.fillers);
  const alerts = honey.alerts || [];
  if (!alerts.length) {
    honeyAlerts.innerHTML =
      '<tr><td colspan="3" class="empty">No honey alerts yet.</td></tr>';
    return;
  }
  honeyAlerts.innerHTML = alerts
    .map((event) => {
      return (
        '<tr class="row-alert">' +
        "<td>" +
        esc(fmtTime(event.time)) +
        "</td>" +
        "<td>" +
        esc(msg(event)) +
        "</td>" +
        "<td>" +
        esc(whoWhat(event)) +
        "</td>" +
        "</tr>"
      );
    })
    .join("");
}

function persistDetail(event){
  const bits = [];
  if (event.value) bits.push("value=" + event.value);
  if (event.old) bits.push("old=" + event.old);
  if (event.new) bits.push("new=" + event.new)
  return bits.join(" | ") || detail(event);
}

function renderPersist() {
  if (!persist || !persist.ok) {
    persistMeta.textContent = "persistence data unavailable";
    persistAlerts.innerHTML = 
      '<tr><td colspan="4" class="empty">—</td></tr>';
    return;
  }
  const c = persist.alert_counts || {};
  persistMeta.textContent = 
    "watch: " +
    (persist.watch_seen ? "seen in logs" : "not seen yet") +
    "\n" +
    "baseline entries: " +
    (persist.baseline_entries == null ? "?": persist.baseline_entries) +
    "\n" +
    "alert mix (last page): run=" +
    (c.run || 0) +
    "startup=" +
    (c.startup || 0) +
    "task = " +
    (c.task || 0) +
    "other = " +
    (c.other || 0)
  const alerts = persist.alerts || [];
  if (!alerts.length) {
    persistAlerts.innerHTML = 
      '<tr><td colspan="4" class = "empty">No persistence alerts yet.</td></tr>';
    return;
  }
  persistAlerts.innerHTML = alerts
    .map((event) => {
      return(
        '<tr class="row-alert">' +
        "<td>" +
        esc(fmtTime(event.time)) +
        "</td>" +
        "<td>" +
        esc(msg(event)) +
        "</td>" +
        "<td>" +
        esc(event.entry || "") +
        "</td>" +
        "<td>" +
        esc(persistDetail(event)) +
        "</td>" +
        "</tr>"
      );
    })
    .join("");
  }

function processDetail(event){
  const bits = [];
  if (event.parent) bits.push("parent=" +event.parent);
  if (event.reasons) bits.push("reasons=" +event.reasons);
  if (event.process_reasons) bits.push("process_reasons=" +event.process_reasons);
  if (event.related) bits.push("related=" +event.related);
  if (event.pid) bits.push("pid=" +event.pid);
  if (event.ppid) bits.push("ppid=" +event.ppid);
  return bits.join(" | ") || detail(event);
}

function renderProcess(){
  if (!processData || !processData.ok) {
    processMeta.textContent = "process data unavailable";
    processAlerts.innerHTML = 
      '<tr><td colspan="4" class="empty">—</td></tr>';
    processCorr.innerHTML = 
      '<tr><td colspan="4" class="empty">—</td></tr>';
    return;
  }
  processMeta.textContent = 
    "mode:" +
    (processData.mode || "?")+
    "\n" +
    "baseline images: " +
    (processData.baseline_images || 0) +
    " | pairs: " +
    (processData.baseline_pairs || 0) +
    "\n" +
    "baseline started: " +
    (processData.started_at || "?");
  const alerts = processData.alerts || [];
  if (!alerts.length) {
    processAlerts.innerHTML = 
      '<tr><td colspan="4" class="empty">No process alerts yet.</td></tr>';
  } else {
    processAlerts.innerHTML = alerts
      .map((event) => {
        return(
          '<tr class="row-alert">' +
          "<td>" +
          esc(fmtTime(event.time)) +
          "</td>" +
          "<td>" +
          esc(msg(event)) +
          "</td>" +
          "<td>" +
          esc(event.image || "") +
          "</td>" +
          "<td>" +
          esc(processDetail(event)) +
          "</td>" +
          "</tr>"
        );
      })
      .join("");
  }
  const corr = processData.correlated || [];
  if (!corr.length) {
    processCorr.innerHTML = 
      `<tr><td colspan="4" class="empty">No correlated alerts yet.</td></tr>`;
  } else {
    processCorr.innerHTML = corr
    .map((event) =>{
      return (
        `<tr class="row-alert">` +
        "<td>" +
        esc(fmtTime(event.time)) +
        "</td>" +
        "<td>" +
        esc(msg(event)) +
        "</td>" +
        "<td>" +
        esc(event.related || "") +
        "</td>" +
        "<td>" +
        esc(processDetail(event)) +
        "</td>" +
        "</tr>"
      );
    })
    .join("");
  }
}

function networkDetail(event){
  const bits = [];
  if (event.image) bits.push("image=" + event.image);
  if (event.pid) bits.push("pid=" + event.pid);
  if (event.reasons) bits.push("reasons=" + event.reasons);
  if (event.related) bits.push("related=" + event.related);
  if (event.links) bits.push("links=" + event.links);
  return bits.join(" | ") || detail(event);
}

function renderNetwork(){
  if (!networkData || !networkData.ok) {
    networkMeta.textContent = "no network data";
    networkAlerts.innerHTML = 
      '<tr><td colspan="4" class="empty">—</td></tr>';
    networkLinked.innerHTML = 
      '<tr><td colspan="4" class="empty">—</td></tr>';
    return;
  }
  networkMeta.textContent =
    "mode:" +
    (networkData.mode || "?") +
    "\n" +
    "baseline flows: " +
    (networkData.flows || 0) +
    "\n" +
    "baseline started: " +
    (networkData.started_at || "?");
  const alerts = networkData.alerts || [];
  if (!alerts.length) {
    networkAlerts.innerHTML = 
      '<tr><td colspan="4" class="empty">No network alerts yet.</td></tr>';
  } else {
    networkAlerts.innerHTML = alerts
      .map((event) => {
        const remote =
          (event.remote_ip || "") +
          (event.remote_port ? ":" + event.remote_port : "");
        return (
          '<tr class="row-alert">' +
          "<td>" +
          esc(fmtTime(event.time)) +
          "</td>" +
          "<td>" +
          esc(msg(event)) +
          "</td>" +
          "<td>" +
          esc(remote) +
          "</td>" +
          "<td>" +
          esc(networkDetail(event)) +
          "</td>" +
          "</tr>"
        );
      })
      .join("");
  }
  const linked = networkData.linked || [];
  if (!linked.length) {
    networkLinked.innerHTML = 
      '<tr><td colspan="4" class="empty">Nothing linked yet.</td></tr>';
  } else {
    networkLinked.innerHTML = linked
      .map((event) => {
        return (
          '<tr class="row-alert">' +
          "<td>" +
          esc(fmtTime(event.time)) +
          "</td>" +
          "<td>" +
          esc(msg(event)) +
          "</td>" +
          "<td>" +
          esc(event.related || "") +
          "</td>" +
          "<td>" +
          esc(networkDetail(event)) +
          "</td>" +
          "</tr>" 
        );
      })
      .join("");
  };
}

async function setSwitch(name, value) {
  const body = {};
  body[name] = value;
  try{
    await fetch("/api/control", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
  } catch(err) {
    statusLine.textContent = "cannot reach server";
  }
  refresh();
}

async function setPlugins(id,value) {
  const body = {plugins: {}};
  body.plugins[id] = value;
  try{
    await fetch("/api/control",{
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
  } catch(err){
    statusLine.textContent = "plugin toggle failed";
  }
  refresh();
}

function renderPlugins() {
  if (!pluginsData || !pluginsData.ok) {
    if (pluginsMeta) {
      pluginsMeta.classList.remove("hidden");
      pluginsMeta.textContent = "no plugin data";
    }
    if (pluginsRows) pluginsRows.innerHTML = "";
    return;
  }
  const items = pluginsData.items || [];
  if (!items.length){
    if (pluginsMeta){
      pluginsMeta.classList.remove("hidden");
      pluginsMeta.textContent = "no plugins installed yet.";
    }
    if (pluginsRows){
      pluginsRows.innerHTML = 
        '<div class="empty">use + to install an addon</div>';
    }
    return ;
  }
  if (pluginsMeta){
    pluginsMeta.classList.add("hidden");
    pluginsMeta.textContent = "";
  }
  if (!pluginsRows) return;
  pluginsRows.innerHTML = items
    .map((p) => {
      return(
        '<div class="control-row">' +
        "<label>" +
        '<input type="checkbox" data-plugin="' +
        esc(p.id) +
        '"' +
        (p.on ? " checked" : "") + 
        ">" +
        esc(p.name || p.id) + 
        "</label>" +
        "<div>" + 
        esc(p.about || "") +
        (p.version ? " v"+esc(p.version) : "") +
        "</div>" +
        "</div>"
      );
    })
    .join("");
  pluginsRows.querySelectorAll("input[data-plugin]").forEach((el) => {
    el.addEventListener("change", () => {
      setPlugins(el.getAttribute("data-plugin"), el.checked);
    })
  });
}

function renderAddons(){
  if (!pluginsCatalogRows) return;
  const items = (addonsData && addonsData.items) || [];
  if (!items.length){
    pluginsCatalogRows.innerHTML = 
      '<tr><td colspan="4" class="empty">Nothing to add yet.</td></tr>';
    return;
  }
  pluginsCatalogRows.innerHTML = items
    .map((p) =>{
      const cell = p.installed
        ? '<button type="button" data-addon-remove="' +
        esc(p.id) +
        '">Uninstall</button>' 
        : '<button type="button" data-addon-install="' +
        esc(p.id) +
        '">install</button>';
      return (
        "<tr>" +
        "<td>" + esc(p.name || p.id) + "</td>" +
        "<td>" + esc(p.version || "") + "</td>" +
        "<td>" + esc(p.about || "") + "</td>" +
        "<td>" +cell+  "</td>" +
        "</tr>"
      );
    })
    .join("");
  pluginsCatalogRows.querySelectorAll("button[data-addon-install]").forEach((btn) => {
    btn.addEventListener("click", () => {
      addonAction("install", btn.getAttribute("data-addon-install"));
    });
  });
  pluginsCatalogRows.querySelectorAll("button[data-addon-remove]").forEach((btn) => {
    btn.addEventListener("click", () => {
      addonAction("remove", btn.getAttribute("data-addon-remove"));
    });
  });
}

async function addonAction(action,id){
  if (!id) return;
  try{
    const res = await fetch("/api/addons",{
      method: "POST",
      headers: {"Content-Type":"application/json"},
      body: JSON.stringify({action:action,id:id}),
      cache: "no-store",
    });
    const raw = await res.json().catch(() => null);
    if (!res.ok || !raw || !raw.ok) {
      statusLine.textContent = 
        (raw && raw.error) ||
        ("addon action failed ("+ res.status +")")
      return;
    }
    const fresh = await getJson("/api/addons");
    if (fresh) addonsData = fresh;
    renderAddons();
    refresh(); 
  } catch(err) {
    statusLine.textContent = "addon action failed";
  }
}
async function muteFor(name, minutes) {
  const body = { mute_minutes: {} };
  body.mute_minutes[name] = minutes;
  try {
    await fetch("/api/control", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
  } catch (err) {
    statusLine.textContent = "control post failed";
  }
  refresh();
}
function renderControl(){
  if (!controlData || !controlData.ok) {
    controlMeta.textContent = "no control data";
    controlRows.innerHTML = "";
    controlLog.innerHTML =
      '<tr><td colspan="3" class="empty">—</td></tr>';
    return;
  }
  const sw = controlData.switches || {};
  const running = controlData.running || {};
  const mutedUntil = controlData.muted_until || {};
  const names = ["honey", "persistence", "process", "network", "files","defend"];
  const runList = names.filter((n) => !!running[n]).join(" ") || "none";
  controlMeta.textContent =
    "agent: " +
    (controlData.alive ? "up" : "not seen yet") +
    "\n" +
    "running: " +
    runList;

  const typing = 
  document.activeElement &&
  document.activeElement.classList &&
  document.activeElement.classList.contains("mute-mins");
  if (!typing) {
    controlRows.innerHTML = names
      .map((name) => {
        const on = !!sw[name];
        let untilLine = "";
        if (mutedUntil[name]) {
          untilLine =
            "<div>until " + esc(fmtTime(mutedUntil[name])) + "</div>";
        }
        return (
          '<div class="control-row">' +
          "<label>" +
          '<input type="checkbox" data-switch="' +
          name +
          '"' +
          (on ? " checked" : "") +
          "> " +
          name +
          "</label>" +
          untilLine +
          "<div>" +
          '<input type="number" min="1" step="1" class="mute-mins" data-mute="' +
          name +
          '" placeholder="min"> min ' +
          '<button type="button" class="mute-go" data-mute="' +
          name +
          '">ok</button>' +
          "</div>" +
          "</div>"
        );
      })
      .join("");
    controlRows.querySelectorAll("input[data-switch]").forEach((el) => {
      el.addEventListener("change", () => {
        setSwitch(el.getAttribute("data-switch"), el.checked);
      });
    });
    controlRows.querySelectorAll("button.mute-go").forEach((el) => {
      el.addEventListener("click", () => {
        const name = el.getAttribute("data-mute");
        const box = controlRows.querySelector(
          'input.mute-mins[data-mute="' + name + '"]'
        );
        const mins = box ? parseInt(box.value, 10) : 0;
        if (!mins || mins < 1) return;
        muteFor(name, mins);
      });
    });
    controlRows.querySelectorAll("input.mute-mins").forEach((el) => {
      el.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter") return;
        const mins = parseInt(el.value, 10);
        if (!mins || mins < 1) return;
        muteFor(el.getAttribute("data-mute"), mins);
      });
    });
  }
  const recent = controlData.recent || [];
  if (!recent.length) {
    controlLog.innerHTML =
      '<tr><td colspan="3" class="empty">Nothing yet.</td></tr>';
  } else {
    controlLog.innerHTML = recent
      .map((event) => {
        return (
          "<tr>" +
          "<td>" +
          esc(fmtTime(event.time)) +
          "</td>" +
          "<td>" +
          esc(event.kind || "") +
          "</td>" +
          "<td>" +
          esc(msg(event)) +
          "</td>" +
          "</tr>"
        );
      })
      .join("");
  }
}

function renderIncident(){
  if (!incidentData || !incidentData.ok){
    incidentMeta.textContent = "no incident data";
    incidentList.innerHTML = 
      '<tr><td colspan="4" class="empty">—</td></tr>';
    incidentTimeline.textContent = "";
    return;
  }
  const items = incidentData.items || [];
  incidentMeta.textContent = items.length + " stories";
  if (!items.length) {
    incidentList.innerHTML = 
      '<tr><td colspan="4" class="empty">No stories yet. need a couple alerts close together.</td></tr>';
    incidentTimeline.textContent = "nothing yet";
    return;
  }
  incidentList.innerHTML = items
    .map((event, i) =>{
      const on = pickedIncident && pickedIncident.time === event.time
        && msg(pickedIncident) == msg(event);
      return (
        '<tr class="row-alert' + (on ? " is-picked" : "") + '" data-ix="' + i + '">' +
        "<td>" +
        esc(fmtTime(event.time)) +
        "</td>" +
        "<td>" +
        esc(msg(event)) +
        "</td>" +
        "<td>" +
        esc(event.related || "") +
        "</td>" +
        "<td>" +
        esc(event.image || "") +
        "</td>" +
        "</tr>"
      );
    })
    .join("");
  incidentList.querySelectorAll("tr[data-ix]").forEach((row) => {
    row.addEventListener("click", () => {
      const ix = parseInt(row.getAttribute("data-ix"), 10);
      pickedIncident = items[ix];
      incidentTimeline.textContent =
        (pickedIncident && pickedIncident.timeline) || "";
      renderIncident();
    });
  });
  if (!pickedIncident && items[0]) {
    pickedIncident = items[0];
  }
  if (pickedIncident && pickedIncident.timeline) {
    incidentTimeline.textContent = pickedIncident.timeline;
  }
}
function renderLogs() {
  const list = visibleEvents();
  if (!list.length) {
    const empty =
      view === "heartbeats"
        ? "No heartbeat rows."
        : "No log rows yet. Start the agent.";
    rows.innerHTML =
      '<tr><td colspan="4" class="empty">' + empty + "</td></tr>";
    return;
  }
  rows.innerHTML = list
    .map((event) => {
      const kind = event.kind || "other";
      const cls = kind === "alert" ? ' class="row-alert"' : "";
      return (
        "<tr" +
        cls +
        ">" +
        "<td>" +
        esc(fmtTime(event.time)) +
        "</td>" +
        "<td>" +
        esc(kind) +
        "</td>" +
        "<td>" +
        esc(msg(event)) +
        "</td>" +
        "<td>" +
        esc(detail(event)) +
        "</td>" +
        "</tr>"
      );
    })
    .join("");
}
function fileDetail(event){
  const bits = [];
  if(event.old) bits.push("old="+event.old);
  if(event.new) bits.push("new="+event.new);
  if(event.value) bits.push("value="+event.value);
  return bits.join(" | ") || detail(event);
}
function renderFiles(){
  if (!filesData || !filesData.ok){
    filesMeta.textContent = "no files data";
    filesRows.innerHTML = '<tr><td colspan="3" class="empty">—</td></tr>';
    filesAlerts.innerHTML = '<tr><td colspan="4" class="empty">—</td></tr>';
    return;
  }
  filesMeta.textContent = 
    (filesData.count || 0) + " files\n" +
    "watch: " + (filesData.watch_seen ? "seen in logs" : "not seen yet");
  const list = filesData.files || [];
  if (!list.length){
    filesRows.innerHTML = '<tr><td colspan="3" class="empty">No files configured.</td></tr>';
  } else {
    filesRows.innerHTML = list.map((row) => {
      return(
        "<tr>" +
        "<td>" + esc(row.name || "") + "</td>" +
        "<td>" + esc(row.path || "") + "</td>" +
        "<td>" + esc(row.state || "") + "</td>" +
        "</tr>"
      );
    }).join("");
  }
  const alerts = filesData.alerts || [];
  if(!alerts.length){
    filesAlerts.innerHTML = '<tr><td colspan="4" class="empty">No file alerts yet.</td></tr>';
    return;
  }
  filesAlerts.innerHTML = alerts.map((event) =>{
    return(
      '<tr class="row-alert">' +
      "<td>" + esc(fmtTime(event.time)) + "</td>" +
      "<td>" + esc(msg(event)) + "</td>" +
      "<td>" + esc(event.path || "") + "</td>" +
      "<td>" + esc(fileDetail(event)) + "</td>" +
      "</tr>"
    )
  }).join("")
}

function render() {
  const titles = {
    logs: "Logs",
    heartbeats: "Heartbeats",
    honey: "Honeyfiles",
    persistence: "Persistence",
    process: "Process",
    network: "Network",
    control: "Control",
    incidents: "Incidents",
    files: "Files",
    plugins: "Plugins",
  };
  viewTitle.textContent = titles[view] || "Logs";
  const showHoney = view === "honey";
  const showPersist = view === "persistence";
  const showProcess = view === "process";
  const showNetwork = view === "network";
  const showControl = view === "control";
  const showIncident = view === "incidents";
  const showFiles = view === "files";
  const showPlugins = view === "plugins";
  panelLogs.classList.toggle(
    "hidden",
    showHoney || showPersist || showProcess || showNetwork || showControl || showIncident || showFiles || showPlugins
  );
  panelHoney.classList.toggle("hidden", !showHoney);
  panelPersist.classList.toggle("hidden", !showPersist);
  panelProcess.classList.toggle("hidden", !showProcess);
  panelNetwork.classList.toggle("hidden", !showNetwork);
  panelControl.classList.toggle("hidden", !showControl);
  panelIncidents.classList.toggle("hidden", !showIncident);
  panelFiles.classList.toggle("hidden", !showFiles);
  panelPlugins.classList.toggle("hidden", !showPlugins);
  if (showHoney) {
    renderHoney();
  } else if(showPersist){
    renderPersist();
  } else if(showProcess){
    renderProcess();
  } else if(showNetwork){
    renderNetwork();
  } else if(showControl){
    renderControl();
  } else if(showIncident){
    renderIncident();
  } else if(showFiles){
  } else if(showPlugins){
    renderPlugins();
  }
  else {
    renderLogs();
  }
}

function setView(next) {
  view = next;
  navItems.forEach((btn) => {
    btn.classList.toggle("is-on", btn.getAttribute("data-view") === next);
  });
  render();
}

async function getJson(url) {
  try {
    const res = await fetch(url, {cache: "no-store"})
    if (!res.ok) return null;
    return await res.json();
  } catch (err){
    return null;
  }
}
async function refresh() {
  try {
    const [evData, honeyData, persistData, processRaw, networkRaw, controlRaw, incidentRaw,filesRaw,pluginRaw,addonsRaw] = await Promise.all([
      getJson("/api/events?limit=500"),
      getJson("/api/honey"),
      getJson("/api/persistence"),
      getJson("/api/process"),
      getJson("/api/network"),
      getJson("/api/control"),
      getJson("/api/incident"),
      getJson("/api/files"),
      getJson("/api/plugin"),
      getJson("/api/addons"),
    ]);
    if (!evData) {
      statusLine.textContent = "cannot reach server";
      return;
    }
    events = evData.events || [];
    if (honeyData) honey = honeyData;
    if (persistData) persist = persistData;
    if (processRaw) processData = processRaw;
    if (networkRaw) networkData = networkRaw;
    if (controlRaw) controlData = controlRaw;
    if (incidentRaw) incidentData = incidentRaw;
    if (filesRaw) filesData = filesRaw;
    if (pluginRaw) pluginsData = pluginRaw;
    if (addonsRaw) addonsData = addonsRaw;
    statusLine.textContent = "";
    render();
  } catch (err) {
    statusLine.textContent = "cannot reach server";
  }
}
navItems.forEach((btn) => {
  btn.addEventListener("click", () => setView(btn.getAttribute("data-view")));
});
if (pluginsAddBtn && pluginsCatalog) {
  pluginsAddBtn.addEventListener("click", () => {
    pluginsCatalog.classList.remove("hidden");
    pluginsCatalog.style.display = "";
    getJson("/api/addons").then((raw) => {
      if (raw) addonsData = raw;
      renderAddons();
    });
  });
}
if (pluginsCatalogClose && pluginsCatalog){
  pluginsCatalogClose.addEventListener("click", () => {
    pluginsCatalog.classList.add("hidden");
    pluginsCatalog.style.display = "";
  });
}
if (pluginsCatalog) {
  pluginsCatalog.addEventListener("click", (ev) => {
    if (ev.target === pluginsCatalog) {
      pluginsCatalog.classList.add("hidden");
      pluginsCatalog.style.display = "";
    }
  });
}
refresh();
setInterval(refresh, 3000);