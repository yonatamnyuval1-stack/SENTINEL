from event import log_event
class Plugin:
    def setup(self):
        log_event("system","wifi plugin is on",source="wifi")

    def stop(self):
        log_event("system","wifi plugin is off",source="wifi")