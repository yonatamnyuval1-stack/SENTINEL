import subprocess
import threading
import json
from pathlib import Path
from event import log_event
from incident import maybe_bluetooth_incident
_here = Path(__file__).resolve().parent
if _here.parent.name == "addons":
    DATA_DIR = _here.parents[1] / "agent" / "data"
else:
    DATA_DIR = _here.parents[1] / "data"
SEEN_FILE = DATA_DIR / "bluetooth_seen.json"

def _keep_device(name, status, dev_id):
    name = (name or "").strip()
    status = (status or "").strip().lower()
    dev_id = (dev_id or "").strip()
    if not name or not dev_id:
        return False
    low = name.lower()
    junk = (
        "enumerator",
        "service",
        "protocol",
        "generic attribute",
        "profile",
        "rfcomm",
        "microsoft bluetooth",
        "bluetooth adapter",
        "radio",
    )
    for word in junk:
        if word in low:
            return False
    if "bthle\\dev_" in dev_id.lower() or "bthenum\\{" in dev_id.lower():
        return True
    if "dev_" in dev_id.lower():
        return True
    if status in ("ok","") and len(name) <= 40:
        return True
    return False
        
def _devices():
    found = {}
    try:
        out = subprocess.check_output(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
                "ForEach-Object { $_.InstanceId + '|' + $_.FriendlyName + '|' + $_.status}",
            ],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return found
    for line in out.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        parts = line.split("|",2)
        if len(parts) < 2:
            continue
        dev_id = parts[0].strip()
        name = parts[1].strip() or dev_id
        status = parts[2].strip() if len(parts) > 2 else ""
        if not dev_id:
            continue
        if not _keep_device(name,status,dev_id):
            continue
        found[dev_id] = name
    return found

def _load_seen():
    if not SEEN_FILE.exists():
        return {}
    try:
        raw = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError):
        return {}
    return raw

def _save_seen(seen):
    try:
        DATA_DIR.mkdir(parents=True,exist_ok=True)
        SEEN_FILE.write_text(
            json.dumps(seen, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass

def _mark_seen(instance,name):
    instance = (instance or "").strip()
    if not instance:
        return False
    seen = _load_seen()
    again = instance in seen
    seen[instance] = {"name": name or ""}
    _save_seen(seen)
    return again

class Plugin:
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._warm = False
        self._seen = {}

    def setup(self):
        self._stop.clear()
        self._warm = False
        self._seen = {}
        if self._thread and self._thread.is_alive():
            return 
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log_event("system","bluetooth plugin is on",source="bluetooth")

    def stop(self):
        self._stop.set()
        log_event("system","bluetooth plugin is off",source="bluetooth")

    def _loop(self):
        while not self._stop.is_set():
            now = _devices()
            if not self._warm:
                self._seen = dict(now)
                self._warm = True
                if now:
                    names = sorted(set(now.values()))
                    log_event(
                        "system",
                        "bluetooth devices already present: " + ", ".join(names[:12]),
                        source="bluetooth",
                    )
                else:
                    log_event(
                        "system",
                        "bluetooth no devices seen",
                        source= "bluetooth",
                    )
            else:
                for dev_id,name in sorted(now.items(), key = lambda x: x[1].lower()):
                    if dev_id not in self._seen:
                        log_event(
                            "alert",
                            "bluetooth device showed up: " + name,
                            source="bluetooth",
                            device= name,
                            instance=dev_id,
                        )
                        again = _mark_seen(dev_id,name)
                        if again:
                            log_event(
                                "alert",
                                "bluetooth device came back: " + name,
                                source = "bluetooth",
                                device=name,
                                instance=dev_id,
                            )
                for dev_id,name in sorted(self._seen.items(), key=lambda x: x[1].lower()):
                    if dev_id not in now:
                        log_event(
                            "alert",
                            "bluetooth device went away: "+name,
                            source="bluetooth",
                            device=name,
                            instance=dev_id,
                        )
                self._seen = dict(now)
            maybe_bluetooth_incident()
            self._stop.wait(4)