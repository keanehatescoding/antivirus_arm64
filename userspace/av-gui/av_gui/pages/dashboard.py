"""Dashboard page - avd's STATUS plus a summary of state read via
`avctl save -` (signature/trust/protected counts, current policy).

Partial address of #103: fanotify acceptance/denial counters are now
visible on the dashboard alongside overflows. Issue #103 also includes
fuzzing targets and other requirements implemented separately."""
import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk

from .. import avd_client, path_validation, procfs_client

_ROWS = [
    "avd status", "uptime", "rules loaded", "fuzzy corpus entries",
    "TLSH corpus entries", "scan queue depth", "scan worker threads",
    "fanotify allowed", "fanotify denied", "fanotify undecided",
    "fanotify overflows",
    "signatures", "trusted binaries", "protected paths",
    "daemon-unavailable policy",
    "scans total", "scans malicious", "scans unavailable",
    "peak scan queue", "scan latency sum (ms)", "scan latency max (ms)",
]

# Row-index slices for the two independent data sources, so a failure in
# one resets only its own rows (the scan-metric rows are appended after
# the procfs rows and belong to the avd source).
_AVD_STATUS_ROWS = _ROWS[1:11] + _ROWS[15:]
_PROCFS_ROWS = _ROWS[11:15]


class Page:
    def __init__(self):
        self.widget = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL, spacing=12,
            margin_top=16, margin_bottom=16, margin_start=16, margin_end=16,
        )

        grid = Gtk.Grid(row_spacing=6, column_spacing=16)
        self.widget.append(grid)

        self._value_labels = {}
        for i, label in enumerate(_ROWS):
            key_lbl = Gtk.Label(label=label + ":", xalign=1)
            key_lbl.add_css_class("dim-label")
            val_lbl = Gtk.Label(label="-", xalign=0)
            grid.attach(key_lbl, 0, i, 1, 1)
            grid.attach(val_lbl, 1, i, 1, 1)
            self._value_labels[label] = val_lbl

        self._error_label = Gtk.Label(xalign=0, wrap=True)
        self._error_label.add_css_class("error")
        self.widget.append(self._error_label)

        self.refresh()

    def _set(self, key, value):
        self._value_labels[key].set_label(str(value))

    def refresh(self):
        """Updates the dashboard with current status from avd and the kernel module."""
        errors = []

        try:
            st = avd_client.status()
            self._set("avd status", "running")
            self._set("uptime", f"{st['uptime_secs']}s")
            self._set("rules loaded", "yes" if st["rules_loaded"] else "no")
            self._set("fuzzy corpus entries", st["fuzzy_corpus_count"])
            self._set("TLSH corpus entries", st["tlsh_corpus_count"])
            self._set("scan queue depth", st["scan_queue_len"])
            self._set("scan worker threads", st["scan_threads"])
            # .get(): older daemons answer a 6- or 10-field STATUS with
            # no fanotify/scan-metric counters - show "-" rather than
            # failing the whole refresh against them.
            self._set("fanotify allowed", st.get("fanexec_allowed", "-"))
            self._set("fanotify denied", st.get("fanexec_denied", "-"))
            self._set("fanotify undecided", st.get("fanexec_undecided", "-"))
            self._set("fanotify overflows", st.get("fanexec_overflows", "-"))
            self._set("scans total", st.get("scan_total", "-"))
            self._set("scans malicious", st.get("scan_malicious", "-"))
            self._set("scans unavailable", st.get("scan_unavailable", "-"))
            self._set("peak scan queue", st.get("scan_queue_peak", "-"))
            self._set("scan latency sum (ms)",
                      st.get("scan_latency_sum_ms", "-"))
            self._set("scan latency max (ms)",
                      st.get("scan_latency_max_ms", "-"))
        except avd_client.AvdError as exc:
            self._set("avd status", "unreachable")
            for key in _AVD_STATUS_ROWS:
                self._set(key, "-")
            errors.append(path_validation.for_display(f"avd: {exc}"))

        try:
            state = procfs_client.read_state()
            self._set("signatures", len(state["signatures"]))
            self._set("trusted binaries", len(state["trust"]))
            self._set("protected paths", len(state["protected"]))
            self._set(
                "daemon-unavailable policy",
                path_validation.for_display(state["policy"] or "-"),
            )
        except procfs_client.ProcfsError as exc:
            for key in _PROCFS_ROWS:
                self._set(key, "-")
            errors.append(path_validation.for_display(f"avctl: {exc}"))

        self._error_label.set_label("\n".join(errors))
