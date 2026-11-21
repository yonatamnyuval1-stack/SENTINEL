import time
from datetime import datetime
from event import log_event
from honeyfiles import HoneyfileGuard
from persistence import PersistenceWatch
from process_watch import ProcessWatch
from network_watch import NetworkWatch
from control import bump_heartbeat, load_control, want_running, clear_finished_mutes, want_plugin
from files_watch import FilesWatch
from plugins import list_plugins,load_plugin
def main():
    print("SENTINEL starting...")
    print("Press Ctrl+C to stop.\n")
    log_event("system", "SENTINEL started")
    honey = HoneyfileGuard()
    honey.setup()
    persist = PersistenceWatch()
    persist.setup()
    process = ProcessWatch()
    process.setup()
    network = NetworkWatch()
    network.setup()
    files = FilesWatch()
    files.setup()
    on = {
        "honey": True,
        "persistence": True,
        "process": True,
        "network": True,
        "files": True,
    }
    parts = {
        "honey": honey,
        "persistence": persist,
        "process": process,
        "network": network,
        "files": files,
    }
    plugins_meta = list_plugins()
    plugins_parts = {}
    plugins_on = {}
    for info in plugins_meta:
        obj = load_plugin(info)
        if obj is None:
            log_event("system","plugin failed to load: "+info["id"])
            continue
        plugins_parts[info["id"]] = obj
        plugins_on[info["id"]] = False
        log_event("system","plugin found: "+info["id"])
    try:
        while True:
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            wanted = load_control()
            wanted, finished = clear_finished_mutes(wanted)
            for name in finished:
                log_event("system", name + " mute over")
            for name, watcher in parts.items():
                want = want_running(wanted, name)
                if want and not on[name]:
                    watcher.setup()
                    on[name] = True
                    log_event("system", name + " started")
                elif (not want) and on[name]:
                    watcher.stop()
                    on[name] = False
                    log_event("system", name + " stopped")
            for pid, watcher in plugins_parts.items():
                want = want_plugin(wanted, pid)
                if want and not plugins_on[pid]:
                    watcher.setup()
                    plugins_on[pid] = True
                    log_event("system","plugin started:"+ pid)
                elif (not want) and plugins_on[pid]:
                    watcher.stop()
                    plugins_on[pid] = False
                    log_event("system","plugin stopped: " + pid)
            bump_heartbeat(on)
            print(f"[{now}] SENTINEL is running")
            time.sleep(3)
    except KeyboardInterrupt:
        network.stop()
        process.stop()
        persist.stop()
        honey.stop()
        files.stop()
        for pid,watcher in plugins_parts.items():
            if plugins_on.get(pid):
                watcher.stop()
        log_event("system", "SENTINEL stopped by user")
        print("\nSENTINEL stopped.")
if __name__ == "__main__":
    main()