import subprocess
import threading
from event import log_event
from incident import maybe_usb_incident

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
                        label = letter + ((" " + name) if name else "")
                        log_event(
                            "alert",
                            "usb drive plugged in: " + label,
                            source="usb",
                            drive=letter,
                            volume=name or "",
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