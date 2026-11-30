import subprocess
import threading
from event import log_event
from incident import maybe_usb_incident
import json
import os
from pathlib import Path
_here = Path(__file__).resolve().parent
if _here.parent.name == "addons":
    DATA_DIR = _here.parents[1] / "agent" / "data"
else:
    DATA_DIR = _here.parents[1] / "data"
SEEN_FILE = DATA_DIR / "usb_seen.json"

def _removable():
    found = {}
    try:
        out = subprocess.check_output(
            [
                "wmic",
                "logicaldisk",
                "where",
                "drivetype=2",
                "get",
                "deviceid,volumename",
                "/format:list",
            ],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError, subprocess.CalledProcessError):
        return found
    letter = ""
    name = ""
    for line in out.splitlines():
        line = line.strip()
        if not line:
            if letter:
                found[letter] = name
            letter = ""
            name = ""
            continue
        if line.lower().startswith("deviceid="):
            letter = line.split("=",1)[1].strip().upper()
        if line.lower().startswith("volumename="):
            name = line.split("=",1)[1].strip()
    if letter:
        found[letter]= name
    return found

def _gb(raw):
    try:
        n= int(raw or 0)
    except (TypeError,ValueError):
        return ""
    if n <= 0:
        return ""
    return str(round(n / (1024**3),1)) + "GB"

def _drive_info(letter):
    info = {"size":"", "fs":"","model":"","serial":""}
    if not letter:
        return info
    try:
        out = subprocess.check_output(
            [
                "wmic",
                "logicaldisk",
                "where",
                "deviceID='" + letter + "'",
                "get",
                "size,FileSystem",
                "/format:list",
            ],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        out = ""
    for line in out.splitlines():
        line = line.strip()
        low = line.lower()
        if low.startswith("size="):
            info["size"] = _gb(line.split("=",1)[1].strip())
        if low.startswith("filesystem="):
            info["fs"] = line.split("=",1)[1].strip()
    try:
        dout = subprocess.check_output(
            [
                "wmic",
                "diskdrive",
                "where",
                "InterfaceType='USB'",
                "get",
                "Model,SerialNumber",
                "/format:list",
            ],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return info
    model = ""
    serial = ""
    for line in dout.splitlines():
        line = line.strip()
        low = line.lower()
        if not line:
            if model and not info["model"]:
                info["model"] = model
                info["serial"] = serial
            model = ""
            serial = ""
            continue
        if low.startswith("model="):
            model = line.split("=",1)[1].strip()
        if low.startswith("serialnumber="):
            serial = line.split("=",1)[1].strip()
    if model and not info["model"]:
        info["model"] = model
        info["serial"] = serial
    return info

def _load_seen():
    if not SEEN_FILE.exists():
        return {}
    try:
        raw = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return raw

def _save_seen(seen):
    try:
        DATA_DIR.mkdir(parents=True,exist_ok=True)
        SEEN_FILE.write_text(
            json.dumps(seen, ensure_ascii=False,indent=2) + "\n",
            encoding="utf-8"
        )
    except OSError:
        pass

def _mark_seen(serial,model,volume):
    serial = (serial or "").strip()
    if not serial:
        return False
    seen = _load_seen()
    again = serial in seen
    seen[serial] = {
        "model": model or "",
        "volume": volume or ""
    }
    _save_seen(seen)
    return again

def _scan_root(letter):
    hits = []
    if not letter:
        return hits
    root = letter + "\\"
    try:
        names = os.listdir(root)
    except OSError:
        return hits
    for name in names:
        low = name.lower()
        if low == "autorun.inf":
            hits.append(name)
            continue
        if low.endswith(".exe") or low.endswith(".bat") or low.endswith(".cmd") or low.endswith(".js"):
            hits.append(name)
    return hits[:12]

class Plugin:
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._warm  = False
        self._seen = {}

    def setup(self):
        self._stop.clear()
        self._warm = False
        self._seen = {}
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop,daemon=True)
        self._thread.start()
        log_event("system","usb plugin is on",source="usb")

    def stop(self):
        self._stop.set()
        log_event("system","usb plugin is off",source="usb")

    def _loop(self):
        while not self._stop.is_set():
            now = _removable()
            if not self._warm:
                self._seen = dict(now)
                self._warm = True
                if now:
                    bits = []
                    for letter, name in sorted(now.items()):
                        bits.append(letter + ((" " + name) if name else ""))
                    log_event(
                        "system",
                        "usb drives already present: " + ", ".join(bits),
                        source="usb",
                    )
                else:
                    log_event("system", "usb no removable drives", source="usb")
            else:
                for letter, name in sorted(now.items()):
                    if letter not in self._seen:
                        extra = _drive_info(letter)
                        label = letter + ((" " + name) if name else "")
                        bits = [label]
                        if extra.get("size"):
                            bits.append(extra["size"])
                        if extra.get("fs"):
                            bits.append(extra["fs"])
                        if extra.get("model"):
                            bits.append(extra["model"])
                        log_event(
                            "alert",
                            "usb drive plugged in: " + ", ".join(bits),
                            source="usb",
                            drive=letter,
                            volume=name or "",
                            size=extra.get("size") or "",
                            fs= extra.get("fs") or "",
                            model = extra.get("model") or "",
                            serial = extra.get("serial") or "",
                        )
                        again = _mark_seen(
                            extra.get("serial") or "",
                            extra.get("model") or "",
                            name or "",
                        )
                        if again:
                            log_event(
                                "alert",
                                "usb drive came back: "+", ".join(bits),
                                source="usb",
                                drive=letter,
                                volume=name or "",
                                model = extra.get("model") or "",
                                serial = extra.get("serial") or "",
                            )
                        bad = _scan_root(letter)
                        if bad:
                            log_event(
                                "alert",
                                "usb drive has odd files in root: "
                                + letter
                                + " "
                                +", ".join(bad),
                                source="usb",
                                drive=letter,
                                volume= name or "",
                                files= ",".join(bad),
                            )
                for letter in sorted(self._seen.keys()):
                    if letter not in now:
                        old = self._seen.get(letter) or ""
                        label = letter + ((" " + old) if old else "")
                        log_event(
                            "alert",
                            "usb drive removed: " + label,
                            source="usb",
                            drive=letter,
                            volume=old,
                        )
                self._seen = dict(now)
                maybe_usb_incident()
            self._stop.wait(3)