import json
import shutil
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs
ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT/ "static"
EVENTS_FILE = ROOT.parent / "agent" / "data" / "events.jsonl"
HONEY_JSON = ROOT.parent / "agent" / "honey.json"
PROCESS_BASELINE = ROOT.parent / "agent" / "data" / "process_baseline.json"
NETWORK_BASELINE = ROOT.parent / "agent" / "data" / "network_baseline.json"
CONTROL_FILE =  ROOT.parent / "agent" / "data" / "control.json"
HEARTBEAT_FILE = ROOT.parent / "agent" / "data" / "agent_heartbeat.json"
FILES_JSON = ROOT.parent / "agent" / "files.json"
PLUGINS_DIR = ROOT.parent / "agent" / "plugins"
FILES_BASELINE = ROOT.parent / "agent" / "data" / "files_baseline.json"
ADDONS_DIR = ROOT.parent / "addons"
HOST = "127.0.0.1"
PORT = 8787
def read_events(limit=200):
    if not EVENTS_FILE.exists():
        return []
    try:
        size = EVENTS_FILE.stat().st_size
    except OSError:
        return []
    if size <= 0:
        return []
    # Read only a tail chunk — full-file reads of a multi‑MB events.jsonl
    # stall every /api/* call and freeze the dashboard refresh.
    want = min(size, max(65536, int(limit) * 512))
    try:
        with EVENTS_FILE.open("rb") as f:
            if size > want:
                f.seek(size - want)
                blob = f.read()
                cut = blob.find(b"\n")
                if cut != -1:
                    blob = blob[cut + 1 :]
            else:
                blob = f.read()
        text = blob.decode("utf-8", errors="replace")
    except OSError:
        return []
    lines = text.splitlines()
    events = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    events.reverse()
    return events

def build_status(events):
    counts = {"alert": 0, "system": 0, "other": 0}
    for event in events:
        kind = event.get("kind", "other")
        if kind in counts:
            counts[kind] += 1
        else:
            counts["other"] += 1
    return {
        "ok": True,
        "events_file": str(EVENTS_FILE),
        "total": len(events),
        "counts": counts,
    }
def build_honey():
    if not HONEY_JSON.exists():
        return {
            "ok": False,
            "error": "honey.json missing",
            "decoy_root": "",
            "fillers": [],
            "traps": [],
            "alerts": [],
        }
    raw = json.loads(HONEY_JSON.read_text(encoding="utf-8"))
    home = str(Path.home())
    decoy_root = raw.get("decoy_root", "").replace("{home}", home)
    fillers = sorted(raw.get("fillers", {}).keys())
    traps = sorted(raw.get("traps", {}).keys())
    decoy_path = Path(decoy_root)
    trap_rows = []
    for name in traps:
        path = decoy_path / name
        trap_rows.append({
            "name": name,
            "path": str(path),
            "exists": path.exists(),
        })
    filler_rows = []
    for name in fillers:
        path = decoy_path / name
        filler_rows.append({
            "name": name,
            "path": str(path),
            "exists": path.exists(),
        })
    honey_alerts = []
    for event in read_events(limit=800):
        if event.get("kind") != "alert":
            continue
        msg = event.get("message") or ""
        path = str(event.get("path") or "")
        looks_honey = (
            "Trap" in msg
            or event.get("source") == "windows_audit"
            or (decoy_root and decoy_root.lower() in path.lower())
        )
        if not looks_honey:
            continue
        honey_alerts.append(event)
        if len(honey_alerts) >= 40:
            break
    return {
        "ok": True,
        "decoy_root": decoy_root,
        "decoy_exists": decoy_path.exists(),
        "fillers": filler_rows,
        "traps": trap_rows,
        "alerts": honey_alerts,
    }
def build_persistence():
    events = read_events(limit = 1200)
    alerts = []
    baseline_entries = None
    watch_seen = False
    for event in events:
        text = event.get("message") or ""
        if event.get("kind") == "system":
            if "Persistence watch baseline ready" in text and baseline_entries is None:
                baseline_entries = event.get("entries")
            if "Persistence watch started" in text:
                watch_seen = True
        if event.get("kind") == "alert" and event.get("source") == "persistence" and len(alerts) < 50:
            alerts.append(event)
    counts = {"run": 0, "startup": 0, "task": 0, "other": 0}
    for event in alerts:
        entry = str(event.get("entry") or "")
        if entry.startswith("run:"):
            counts["run"] += 1
        elif entry.startswith("startup:"):
            counts["startup"] += 1
        elif entry.startswith("task:"):
            counts["task"] += 1
        else:
            counts["other"] += 1
    return{
        "ok":True,
        "watch_seen": watch_seen or baseline_entries is not None,
        "baseline_entries": baseline_entries,
        "alert_counts": counts,
        "alerts": alerts,
    }
def _files_stamp(path):
    p = Path(path)
    try:
        if not p.exists():
            return "missing"
        st = p.stat()
        return str(st.st_size) + "|" + str(st.st_mtime_ns)
    except OSError:
        return "unreadable"
def build_files():
    paths = []
    if FILES_JSON.exists():
        try:
            raw = json.loads(FILES_JSON.read_text(encoding="utf-8"))
            got = raw.get("paths")
            if isinstance(got, list):
                paths = [str(p) for p in got if str(p).strip()]
        except (OSError, json.JSONDecodeError):
            paths = []
    base = {}
    if FILES_BASELINE.exists():
        try:
            raw = json.loads(FILES_BASELINE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                base = raw
        except (OSError, json.JSONDecodeError):
            base = {}
    rows = []
    for path in paths:
        cur = _files_stamp(path)
        old = base.get(path)
        if old is None:
            state = "?"
        elif cur == "missing":
            state = "missing"
        elif cur != old:
            state = "changed"
        else:
            state = "ok"
        rows.append({
            "name": Path(path).name or path,
            "path": path,
            "state": state,
        })
    alerts = []
    watch_seen = False
    for event in read_events(limit=1200):
        text = event.get("message") or ""
        if event.get("kind") == "system" and "files watch started" in text:
            watch_seen = True
        if event.get("kind") != "alert":
            continue
        if event.get("source") != "files":
            continue
        if len(alerts) >= 40:
            break
        alerts.append(event)
    return {
        "ok": True,
        "watch_seen": watch_seen,
        "count": len(rows),
        "files": rows,
        "alerts": alerts,
    }
def build_process():
    mode = None
    images = 0
    pairs = 0
    started_at = None
    if PROCESS_BASELINE.exists():
        try:
            raw = json.loads(PROCESS_BASELINE.read_text(encoding = "utf-8"))
            images = len(raw.get("images") or {})
            pairs = len(raw.get("pairs") or {})
            started_at = raw.get("started_at")
        except(OSError, json.JSONDecodeError):
            pass
    process_alerts = []
    corr_alerts = []
    for event in read_events(limit=1200):
        src = event.get("source") or ""
        text = event.get("message") or ""
        if event.get("kind") == "system" and "Process watch started" in text:
            if mode is None:
                mode = event.get("mode")
            continue
        if event.get("kind") != "alert":
            continue
        if src == "correlation":
            if len(corr_alerts) < 40:
                corr_alerts.append(event)
            continue
        if src == "process_etw":
            if len(process_alerts) < 50:
                process_alerts.append(event)
    return {
            "ok": True,
            "mode": mode or "unknown",
            "started_at": started_at,
            "baseline_images": images,
            "baseline_pairs": pairs,
            "alerts": process_alerts,
            "correlated": corr_alerts,
        }
def build_network():
    mode = None
    flows = 0
    started_at = None
    if NETWORK_BASELINE.exists():
        try:
            raw = json.loads(NETWORK_BASELINE.read_text(encoding="utf-8"))
            flows = len(raw.get("flows") or "")
            started_at = raw.get("started_at")
        except (OSError, json.JSONDecodeError):
            pass
    alerts = []
    linked = []
    for event in read_events(limit=1200):
        src = event.get("source") or ""
        text = event.get("message") or ""
        if event.get("kind") == "system" and "network watch is up" in text:
            if mode is None:
                mode = event.get("mode")
            continue
        if event.get("kind") != "alert":
            continue
        if src == "network_corr":
            if len(linked) < 40:
                linked.append(event)
            continue
        if src == "network_tcp":
            if len(alerts) < 50:
                alerts.append(event)
    return{
        "ok": True,
        "mode": mode or "?",
        "started_at": started_at,
        "flows": flows,
        "alerts": alerts,
        "linked": linked,
    }
def build_incident():
    items = []
    for event in read_events(limit=1500):
        if event.get("kind") != "alert":
            continue
        if (event.get("source") or "") != "incident":
            continue
        items.append(event)
        if len(items) >= 40:
            break
    return {
        "ok": True,
        "count": len(items),
        "items": items,
    }
def build_control():
    alive = False
    last = None
    running = {
        "honey": False,
        "persistence": False,
        "process": False,
        "network": False,
        "files": False,
    }
    muted_until = {}
    if HEARTBEAT_FILE.exists():
        try:
            raw = json.loads(HEARTBEAT_FILE.read_text(encoding = "utf-8"))
            last = raw.get("time")
            raw_run = raw.get("running")
            if isinstance(raw_run, dict):
                for key in running:
                    if key in raw_run:
                        running[key] = bool(raw_run[key])
            if last:
                from datetime import datetime,timezone
                t = datetime.fromisoformat(last)
                age = (datetime.now(timezone.utc) - t).total_seconds()
                alive = age < 15
        except(OSError, json.JSONDecodeError, ValueError):
            pass
    switches = {
        "honey": True,
        "persistence": True,
        "process": True,
        "network": True,
        "defend": False,
        "files": True,
    }
    if CONTROL_FILE.exists():
        try:
            raw = json.loads(CONTROL_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in switches:
                    if key in raw:
                        switches[key] = bool(raw[key])
                raw_muted = raw.get("muted_until")
                if isinstance(raw_muted, dict):
                    for key in switches:
                        if key in raw_muted and raw_muted[key]:
                            muted_until[key] = str(raw_muted[key])
        except(OSError, json.JSONDecodeError):
            pass
    recent = []
    for event in read_events(limit=800):
        if event.get("kind") != "system":
            continue
        text = (event.get("message") or "").lower()
        if (
            text.endswith(" started")
            or text.endswith(" stopped")
            or "watch started" in text
            or "watch is up" in text
        ):
            recent.append(event)
            if len(recent) >= 40:
                break
    return {
        "ok": True,
        "alive": alive,
        "last_seen": last,
        "switches": switches,
        "recent": recent,
        "running": running,
        "muted_until": muted_until,
    }
def build_plugins():
    items = []
    enabled = {}
    if CONTROL_FILE.exists():
        try:
            raw = json.loads(CONTROL_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("plugins"),dict):
                for k,v in raw["plugins"].items():
                    enabled[str(k)] = bool(v)
        except (OSError,json.JSONDecodeError):
            pass
    if PLUGINS_DIR.is_dir():
        for folder in sorted(PLUGINS_DIR.iterdir()):
            if not folder.is_dir():
                continue
            meta = folder / "plugin.json"
            if not meta.exists():
                continue
            try:
                info = json.loads(meta.read_text(encoding="utf-8"))
            except (OSError,json.JSONDecodeError):
                continue
            if not isinstance(info, dict):
                continue
            pid = str(info.get("id")or folder.name)
            items.append({
                "id":pid,
                "name": str(info.get("name")or pid),
                "about": str(info.get("about")or ""),
                "version": str(info.get("version")or "0.1"),
                "on": bool(enabled.get(pid,False))
            })
    return{"ok":True,"count":len(items),"items":items}

def build_addons():
    installed=  set()
    if PLUGINS_DIR.is_dir():
        for folder in PLUGINS_DIR.iterdir():
            if folder.is_dir() and (folder/ "plugin.json").exists():
                installed.add(folder.name.lower())
    items = []
    if not ADDONS_DIR.is_dir():
        return {"ok":True,"count":0,"items":items}
    for folder in sorted(ADDONS_DIR.iterdir()):
        if not folder.is_dir():
            continue
        meta = folder / "plugin.json"
        if not meta.exists():
            continue
        try:
            info = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(info, dict):
            continue
        pid = str(info.get("id") or folder.name)
        items.append({
            "id":pid,
            "name": str(info.get("name") or pid),
            "about": str(info.get("about") or ""),
            "version": str(info.get("version") or "0.1"),
            "installed": pid.lower() in installed or folder.name.lower() in installed,
        })
    return {"ok":True,"count":len(items),"items":items}

def _safe_addon_id(addon_id):
    want = str(addon_id or "").strip().lower()
    if not want or "/" in want or "\\" in want or ".." in want:
        return ""
    return want

def _find_addon_dir(addon_id):
    want = _safe_addon_id(addon_id)
    if not want or not ADDONS_DIR.is_dir():
        return None
    for folder in ADDONS_DIR.iterdir():
        if not folder.is_dir():
            continue
        if folder.name.lower() == want:
            return folder
        meta = folder / "plugin.json"
        if not meta.exists():
            continue
        try:
            info = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(info,dict) and str(info.get("id") or "").lower() == want:
            return folder
    return None

def _find_plugin_dir(addon_id):
    want = _safe_addon_id(addon_id)
    if not want or not PLUGINS_DIR.is_dir():
        return None
    for folder in PLUGINS_DIR.iterdir():
        if not folder.is_dir():
            continue
        if folder.name.lower() == want:
            return folder
        meta = folder / "plugin.json"
        if not meta.exists():
            continue
        try:
            info = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError,json.JSONDecodeError):
            continue
        if isinstance(info, dict) and str(info.get("id") or "").lower() == want:
            return folder
    return None

def install_addon(addon_id):
    src = _find_addon_dir(addon_id)
    if src is None:
        return {"ok": False, "error": "addon not found"}
    dest = PLUGINS_DIR / src.name
    if dest.exists():
        return {"ok": True, "installed": True}
    try:
        PLUGINS_DIR.mkdir(parents=True,exist_ok=True)
        shutil.copytree(src,dest)
    except OSError as err:
        return {"ok":False,"error":str(err)}
    return {"ok": True,"installed": True}

def remove_addon(addon_id):
    dest = _find_plugin_dir(addon_id)
    if dest is None:
        return {"ok":True,"installed":False}
    try:
        shutil.rmtree(dest)
    except OSError as err:
        return {"ok": False, "error": str(err)}
    return {"ok": True,"installed":False}

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)
    def end_headers(self):
        self.send_header("Cache-control","no-store")
        super().end_headers()
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/events":
            qs = parse_qs(parsed.query)
            limit = int(qs.get("limit", ["200"])[0])
            payload = {"events": read_events(limit=limit)}
            return self._json(payload)
        if parsed.path == "/api/status":
            events = read_events(limit=500)
            return self._json(build_status(events))
        if parsed.path == "/api/honey":
            return self._json(build_honey())
        if parsed.path == "/api/persistence":
            return self._json(build_persistence())
        if parsed.path == "/api/process":
            return self._json(build_process())
        if parsed.path == "/api/network":
            return self._json(build_network())
        if parsed.path == "/api/control":
            return self._json(build_control())
        if parsed.path == "/api/incident":
            return self._json(build_incident())
        if parsed.path == "/api/files":
            return self._json(build_files())
        if parsed.path == "/api/plugin":
            return self._json(build_plugins())
        if parsed.path == "/api/addons":
            return self._json(build_addons())
        if parsed.path == "/":
            self.path = "/index.html"
        return super().do_GET()
    def do_POST(self):
        old_plugins = {}
        parsed = urlparse(self.path)
        if parsed.path == "/api/addons":
            length = int(self.headers.get("Content-Length","0") or 0)
            body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                raw = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                return self._json({"ok":False,"error":"bad json"})
            if not isinstance(raw, dict):
                return self._json({"ok":False,"error": "bad json"})
            action = str(raw.get("action") or "").strip().lower()
            addon_id = raw.get("id")
            if action == "install":
                return self._json(install_addon(addon_id))
            if action == "remove":
                return self._json(remove_addon(addon_id))
            return self._json({"ok": False, "error": "bad action"})
        if parsed.path != "/api/control":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            raw = json.loads(body.decode("utf-8"))
        except json.JSONDecodeError:
            return self._json({"ok": False, "error": "bad json"})
        muted_until = {}
        switches = {
            "honey": True,
            "persistence": True,
            "process": True,
            "network": True,
            "defend": False,
            "files": True,
        }
        if CONTROL_FILE.exists():
            try:
                old = json.loads(CONTROL_FILE.read_text(encoding = "utf-8"))
                if isinstance(old, dict):
                    old_plugins = {}
                    if isinstance(old.get("plugins"),dict):
                        for k,v in old["plugins"].items():
                            old_plugins[str(k)] = bool(v)
                    if isinstance(raw.get("plugins"), dict):
                        for k,v in raw["plugins"].items():
                            old_plugins[str(k)] = bool(v)
                    for key in switches:
                        if key in old:
                            switches[key] = bool(old[key])
                    raw_muted = old.get("muted_until")
                    if isinstance(raw_muted, dict):
                        for key in switches:
                            if key in raw_muted and raw_muted[key]:
                                muted_until[key] = str(raw_muted[key])
            except (OSError, json.JSONDecodeError):
                pass
        if isinstance(raw, dict):
            for key in switches:
                if key in raw:
                    switches[key] = bool(raw[key])
            if isinstance(raw.get("plugins"), dict):
                for k, v in raw["plugins"].items():
                    old_plugins[str(k)] = bool(v)
            mute_minutes = raw.get("mute_minutes")
            if isinstance(mute_minutes, dict):
                from datetime import datetime, timedelta, timezone
                now = datetime.now(timezone.utc)
                for key, mins in mute_minutes.items():
                    if key not in switches:
                        continue
                    try:
                        m = int(mins)
                    except (TypeError, ValueError):
                        continue
                    if m <= 0:
                        continue
                    muted_until[key] = (now + timedelta(minutes=m)).isoformat()
        CONTROL_FILE.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(switches)
        payload["muted_until"] = muted_until
        payload["plugins"] = old_plugins
        CONTROL_FILE.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding = "utf-8",
        )
        return self._json(
            {"ok": True, "switches": switches, "muted_until": muted_until}
        )
    def _json(self, payload):
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, fmt, *args):
        return
def main():
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SENTINEL dashboard: http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
        server.server_close()
if __name__ == "__main__":
    main()