import subprocess
import threading
from incident import maybe_wifi_incident
from event import log_event

def _wifi_info():
    ssid = ""
    auth = ""
    cipher = ""
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","interfaces"],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except(OSError,subprocess.CalledProcessError):
        return "","",""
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
        if line.startswith("Cipher"):
            parts = line.split(":",1)
            if len(parts) == 2 and parts[1].strip():
                cipher = parts[1].strip()
    return ssid,auth,cipher

def _is_weak(auth):
    a = (auth or "").lower()
    if not a:
        return False
    if "open" in a:
        return True
    if a == "none" or a.startswith("wep"):
        return True
    return False

def _is_weak_cipher(cipher):
    c = (cipher or "").lower()
    if not c:
        return False
    if "tkip" in c:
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

def _profile_auth(name):
    if not name:
        return "",""
    auth = ""
    cipher = ""
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","profile","name="+name],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return "",""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Authentication"):
            parts = line.split(":",1)
            if len(parts) == 2:
                auth =  parts[1].strip()
        if line.startswith("Cipher"):
            parts = line.split(":",1)
            if len(parts) == 2:
                cipher = parts[1].strip()
    return auth,cipher

def _hosted_on():
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","hostednetwork"],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return False
    for line in out.splitlines():
        line = line.strip()
        if not line.lower().startswith("status"):
            continue
        parts = line.split(":",1)
        if len(parts) != 2:
            continue
        return parts[1].strip().lower().startswith("started")
    return False

def _nearby_ssid():
    names = set()
    try:
        out = subprocess.check_output(
            ["netsh","wlan","show","networks","mode=bssid"],
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
    except (OSError, subprocess.CalledProcessError):
        return names
    for line in out.splitlines():
        line = line.strip()
        if not line.lower().startswith("ssid"):
            continue
        if ":" not in line:
            continue
        key, val = line.split(":",1)
        if "bssid" in key.lower():
            continue
        name = val.strip()
        if name:
            names.add(name)
    return names

def _hotspot_on():
    try:
        out = subprocess.check_output(
        [
            "reg","query",
            r"HKLM\SOFTWARE\Microsoft\WcmSvc\Tethering",
            "/v","TetheringOperationalState",
        ],
        text=True,
        encoding="utf-8",
        errors="ignore",
        )
    except (OSError,subprocess.CalledProcessError):
        return False
    for line in out.splitlines():
        line = line.strip()
        if "TetheringOperationalState" not in line:
            continue
        parts = line.split()
        if not parts:
            continue
        val = parts[-1].lower()
        return val not in ("0x0","0")
    return False

class Plugin:
    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._last = None
        self._warm = False
        self._weak_told = ""
        self._profiles = None
        self._weak_profs = set()
        self._cipher_told = ""
        self._weak_cipher = set()
        self._hosted = None
        self._hotspot = None
        self._nearby = None

    def setup(self):
        self._stop.clear()
        self._last = None
        self._warm = False
        self._weak_told = ""
        self._profiles = None
        self._weak_profs = set()
        self._cipher_told = ""
        self._weak_cipher = set()
        self._hosted = None
        self._hotspot = None
        self._nearby = None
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
            ssid,auth,cipher = _wifi_info()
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
            for name in sorted(now):
                pauth, pcipher = _profile_auth(name)
                if name not in self._weak_profs and _is_weak(pauth):
                    log_event(
                        "alert",
                        "wifi saved profiles looks weak: "+name+"("+pauth+")",
                        source="wifi",
                        profile=name,
                        auth=pauth,
                    )
                    self._weak_profs.add(name)
                if name not in self._weak_cipher and _is_weak_cipher(pcipher):
                    log_event(
                        "alert",
                        "wifi saved profiles cipher looks weak: " + name + "("+pcipher+")",
                        source="wifi",
                        profile=name,
                        cipher=pcipher,
                    )
                    self._weak_cipher.add(name)
            self._weak_profs &= now
            self._weak_cipher &= now
            if ssid and _is_weak_cipher(cipher) and self._cipher_told != ssid:
                log_event(
                    "alert",
                    "wifi cipher looks weak: "+ ssid + "("+cipher+")",
                    source="wifi",
                    ssid=ssid,
                    cipher=cipher,
                ) 
                self._cipher_told = ssid
            if not ssid:
                self._cipher_told = ""
            hosted = _hosted_on()
            if self._hosted is None:
                self._hosted = hosted
                if hosted:
                    log_event(
                        "alert",
                        "wifi hosted network is on",
                        source="wifi",
                    )
            elif hosted != self._hosted:
                if hosted:
                    log_event(
                        "alert",
                        "wifi hosted network is on",
                        source="wifi",
                    )
                else:
                    log_event(
                        "alert",
                        "wifi hosted network turned off",
                        source="wifi",
                    )
                self._hosted = hosted
            hotspot = _hotspot_on()
            if self._hotspot is None:
                self._hotspot = hotspot
                if hotspot:
                    log_event(
                        "alert",
                        "wifi mobile hotspot is on",
                        source="wifi",
                    )
            elif hotspot != self._hotspot:
                if hotspot:
                    log_event(
                        "alert",
                        "wifi mobile hotspot is on",
                        source="wifi",
                    )
                else:
                    log_event(
                        "alert",
                        "wifi mobile hotspot turned off",
                        source="wifi",
                    )
                self._hotspot = hotspot
            near = _nearby_ssid()
            if self._nearby is None:
                self._nearby = near
                if near:
                    log_event(
                        "system",
                        "wifi nearby networks: " + ", ".join(sorted(near)[:12]),
                        source="wifi",
                    )
            else:
                for name in sorted(near - self._nearby):
                    log_event(
                        "alert",
                        "wifi nearby networks showed up: "+ name,
                        source= "wifi",
                        ssid=name,
                    )
                self._nearby = near
            maybe_wifi_incident()
            self._stop.wait(8)