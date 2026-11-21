import json
import importlib.util
from pathlib import Path
PLUGINS_DIR = Path(__file__).resolve().parent / "plugins"

def list_plugins():
    out = []
    if not PLUGINS_DIR.is_dir():
        return out
    for folder in sorted(PLUGINS_DIR.iterdir()):
        if not folder.is_dir():
            continue
        meta_pass = folder / "plugin.json"
        if not meta_pass.exists():
            continue
        try:
            info = json.loads(meta_pass.read_text(encoding="utf-8"))
        except (OSError,json.JSONDecodeError):
            continue
        if not isinstance(info,dict):
            continue
        pid = str(info.get("id") or folder.name)
        out.append({
            "id":pid,
            "name": str(info.get("name") or pid),
            "about": str(info.get("about") or ""),
            "version": str(info.get("version")or "0.1"),
            "folder": folder,
        })
    return out

def load_plugin(info):
    watch_path = info["folder"] / "watch.py"
    if not watch_path.exists():
        return None
    mod_name = "sentinel_plugin_" + info["id"]
    spec = importlib.util.spec_from_file_location(mod_name,watch_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception:
        return None
    if not hasattr(mod, "Plugin"):
        return None
    try:
        return mod.Plugin()
    except Exception:
        return None