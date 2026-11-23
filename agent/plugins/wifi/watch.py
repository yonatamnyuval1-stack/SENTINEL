import subprocess
import threading
from event import log_event

def _current_ssid():
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","interfaces"],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("SSID") and not line.startswith("BSSID"):
            parts = line.split(":",1)
            if len(parts) == 2:
                return(parts[1].strip())
    return ""

class Plugin:
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._last = None
        self._warm = False
    def setup(self):
        self._stop.clear()
        self._last = None
        self._warm = False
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
            ssid = _current_ssid()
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
            self._stop.wait(8)