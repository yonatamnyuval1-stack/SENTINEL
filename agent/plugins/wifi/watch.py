import subprocess
import threading
from event import log_event

def _wifi_info():
    ssid = ""
    auth = ""
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","interfaces"],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except(OSError,subprocess.CalledProcessError):
        return "",""
    for line in out.splitlines():
        line= line.strip()
        if line.startswith("SSID") and not line.startswith("BSSID"):
            parts = line.split(":",1)
            if len(parts) == 2:
                ssid = parts[1].strip()
        if line.startswith("Authentication"):
            parts = line.split(":",1)
            if len(parts) == 2:
                auth = parts[1].strip()
    return ssid,auth

def _is_weak(auth):
    a = (auth or "").lower()
    if not a:
        return False
    if "open" in a:
        return True
    if a == "none" or a.startswith("wep"):
        return True
    return False

def _saved_profiles():
    names = set()
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","profiles"],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return names
    for line in out.splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        key,val = line.split(":",1)
        if "profile" in key.lower() and val.strip():
            names.add(val.strip())
    return names

class Plugin:
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._last = None
        self._warm = False
        self._weak_told = ""
        self._profiles = None
    def setup(self):
        self._stop.clear()
        self._last = None
        self._warm = False
        self._weak_told = ""
        self._profiles = None
        if self._thread and self._thread.is_alive():
            return 
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log_event("system","wifi plugin is on",source="wifi")
    def stop(self):
        self._stop.set()
        log_event("system","wifi plugin is off",source="wifi")
    def _loop(self):
        while not self._stop.is_set():
            ssid,auth = _wifi_info()
            if not self._warm:
                self._last = ssid
                self._warm = True
                if ssid:
                    log_event("system","wifi connected to "+ ssid, source="wifi",ssid=ssid)
                else:
                    log_event("system","wifi not connected",source="wifi")
            elif ssid != self._last:
                if ssid:
                    log_event(
                        "alert",
                        "wifi joined new network: "+ssid,
                        source="wifi",
                        ssid=ssid,
                        old_ssid = self._last or "",
                    )
                else:
                    log_event(
                        "alert",
                        "wifi disconnected",
                        source="wifi",
                        old_ssid = self._last or "",
                    )
                self._last = ssid
            if ssid and _is_weak(auth) and self._weak_told != ssid:
                log_event(
                    "alert",
                    "wifi network looks weak: " + ssid + "("+ auth +")",
                    source = "wifi",
                    ssid=ssid,
                    auth=auth,
                )
                self._weak_told = ssid
            if not ssid:
                self._weak_told = ""
            now = _saved_profiles()
            if self._profiles is None:
                self._profiles = now
            else:
                for name in sorted(now - self._profiles):
                    log_event(
                        "alert",
                        "wifi profile saved: " + name,
                        source = "wifi",
                        profile=name,
                    )
                self._profiles = now
            self._stop.wait(8)