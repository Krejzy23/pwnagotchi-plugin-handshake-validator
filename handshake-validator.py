"""On-demand and automatic validation of capture files.
Can be used standalone from the Pwnagotchi web UI, or driven by the
companion app's JSON endpoints. Runs automatically on every sleep cycle."""

import errno
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from threading import Lock, Thread

from flask import abort, jsonify, redirect, render_template_string, request as flask_request
from pwnagotchi.plugins import Plugin


_CAPTURE_SUFFIXES = (".pcap", ".pcapng")
_STATE_PATH = Path("/etc/pwnagotchi/handshake-validator-state.json")
_MAC_IN_NAME = re.compile(
    r"(?<![0-9a-f])(?:[0-9a-f]{12}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|"
    r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4})(?![0-9a-f])",
    re.IGNORECASE,
)

_PAGE_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Handshake Validator</title>
  {% if status.running %}<meta http-equiv="refresh" content="2">{% endif %}
  <style>
    body { background:#111; color:#ddd; font-family:monospace; margin:0; padding:16px; }
    h1 { font-size:1.2em; margin:0 0 12px; }
    h2 { font-size:1em; margin:20px 0 8px; color:#f5a; }
    a.button {
      display:inline-block; padding:6px 12px; margin:4px 4px 4px 0;
      background:#222; border:1px solid #555; color:#ddd; text-decoration:none; border-radius:4px;
    }
    a.button:hover { background:#333; }
    a.danger { border-color:#a33; color:#f88; }
    table { border-collapse:collapse; width:100%; margin-top:8px; }
    td, th { padding:6px 8px; border-bottom:1px solid #333; text-align:left; font-size:0.9em; }
    .muted { color:#888; }
    .bad-tool { color:#f88; }
  </style>
</head>
<body>
  <h1>Handshake Validator</h1>

  {% if not tool_found %}
    <p class="bad-tool">'{{ tool }}' was not found on this device. Install hcxtools to enable checking.</p>
  {% endif %}

  <p class="muted">Capture folder: {{ directory }}</p>

  <h2>Status</h2>
  {% if status.running %}
    <p>Checking: {{ status.checked }} / {{ status.total }} ({{ status.skipped }} already validated, {{ status.quarantined }} quarantined so far)</p>
  {% else %}
    <p>
      Idle. Last run: {{ status.checked }} checked, {{ status.skipped }} skipped, {{ status.quarantined }} quarantined.
      {% if status.errors %}{{ status.errors|length }} error(s).{% endif %}
    </p>
    <a class="button" href="{{ check_url }}">Run check now</a>
  {% endif %}

  {% if status.errors %}
    <h2>Errors from last run</h2>
    <table>
      {% for error in status.errors %}<tr><td>{{ error }}</td></tr>{% endfor %}
    </table>
  {% endif %}

  <h2>Quarantined files ({{ quarantine_files|length }})</h2>
  {% if quarantine_files %}
    <table>
      <tr><th>Name</th><th>Size</th><th>Modified</th><th></th></tr>
      {% for f in quarantine_files %}
      <tr>
        <td>{{ f.display_name or f.name }}</td>
        <td>{{ "%.1f"|format(f.size_bytes / 1000) }} kB</td>
        <td>{{ f.modified }}</td>
        <td><a class="button danger" href="{{ f.delete_url }}" onclick="return confirm('Delete {{ f.name }}?');">Delete</a></td>
      </tr>
      {% endfor %}
    </table>
  {% else %}
    <p class="muted">Nothing in quarantine.</p>
  {% endif %}
</body>
</html>
"""


def capture_display_name(filename):
    title = _MAC_IN_NAME.sub(" ", Path(filename).stem)
    title = "".join(char for char in title if char.isprintable()).strip(" _-.")
    return title[:120] or None


class HandshakeValidator(Plugin):
    __author__ = "ales.krejzl"
    __version__ = "1.6.1"
    __license__ = "GPL3"
    __description__ = (
        "Checks capture files with hcxpcapngtool and quarantines ones with "
        "no crackable handshake. Runs automatically whenever the unit goes "
        "to sleep, can be triggered on demand from the web UI or the "
        "companion app, and lists/deletes quarantined files from either."
    )

    def __init__(self):
        self._directory = "/etc/pwnagotchi/handshakes"
        self._tool = "hcxpcapngtool"
        self._timeout = 10
        self._lock = Lock()
        self._status = dict(running=False, total=0, checked=0, quarantined=0, skipped=0, errors=[])
        self._seen = {}  # path -> {"size": int, "mtime_ns": int}

    def on_config_changed(self, config):
        self._directory = config.get("bettercap", {}).get("handshakes") or self._directory

    def on_loaded(self):
        self._tool = self.options.get("tool_path", self._tool)
        self._timeout = int(self.options.get("timeout_seconds", self._timeout))
        if shutil.which(self._tool) is None:
            logging.error("[handshake-validator] '%s' not found, plugin disabled", self._tool)
        self._seen = self._load_state()
        logging.info("[handshake-validator] loaded, watching %s", self._directory)

    def on_sleep(self, agent, t):
        """Spustí kontrolu automaticky při každém uspání jednotky.
        Pokud už kontrola běží, _trigger_check ji jen tiše přeskočí."""
        started, _ = self._trigger_check()
        if started:
            logging.info("[handshake-validator] starting automatic check on sleep")

    # --- state persistence -------------------------------------------------

    def _load_state(self):
        try:
            with _STATE_PATH.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            logging.exception("[handshake-validator] could not read state file, starting fresh")
        return {}

    def _save_state(self):
        try:
            _STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=str(_STATE_PATH.parent), prefix=".handshake-validator-", suffix=".tmp"
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(self._seen, f)
                os.replace(tmp_name, str(_STATE_PATH))
            except Exception:
                os.unlink(tmp_name)
                raise
        except Exception:
            logging.exception("[handshake-validator] could not write state file")

    # --- webhook routing -----------------------------------------------

    def on_webhook(self, path, request):
        if path in (None, "") and request.method in ("GET", "HEAD"):
            return self._index_page()

        # JSON API, used by the companion app.
        if path == "status" and request.method in ("GET", "HEAD"):
            return self._status_response()
        if path == "check" and request.method == "GET":
            return self._check_response()
        if path == "quarantine" and request.method in ("GET", "HEAD"):
            return self._quarantine_list_response()
        if path == "quarantine/delete" and request.method == "GET":
            return self._quarantine_delete_response(request)

        # Plain-link routes for the web UI page, which just redirect back.
        if path == "ui/check" and request.method == "GET":
            self._trigger_check()
            return redirect(self._base_url(request))
        if path == "ui/quarantine/delete" and request.method == "GET":
            self._quarantine_delete(request.args.get("name", ""))
            return redirect(self._base_url(request))

        abort(404)

    def _base_url(self, request):
        # request.path je něco jako /plugins/handshake-validator/ui/check
        return request.path.rsplit("/", 2)[0] + "/"

    # --- web UI page --------------------------------------------------------

    def _index_page(self):
        with self._lock:
            status = dict(self._status)

        files = self._quarantine_files()
        for f in files:
            f["delete_url"] = f"ui/quarantine/delete?name={f['name']}"

        return render_template_string(
            _PAGE_TEMPLATE,
            status=status,
            tool=self._tool,
            tool_found=shutil.which(self._tool) is not None,
            directory=self._directory,
            check_url="ui/check",
            quarantine_files=files,
        )

    # --- status / check (shared by JSON API and web UI) ---------------------

    def _status_response(self):
        with self._lock:
            body = dict(self._status)
        response = jsonify(**body)
        response.headers["Cache-Control"] = "no-store"
        return response

    def _check_response(self):
        if shutil.which(self._tool) is None:
            abort(503)
        started, status = self._trigger_check()
        body = jsonify(**status)
        if not started:
            return (body, 409) if status["running"] else (body, 200)
        return body, 202

    def _trigger_check(self):
        """Spustí kontrolu, pokud už neběží. Vrátí (started, aktuální_status)."""
        with self._lock:
            if self._status["running"]:
                return False, dict(self._status)

            try:
                all_captures = self._list_captures()
            except OSError:
                return False, dict(self._status)

            targets, skipped = [], 0
            for entry in all_captures:
                try:
                    info = entry.stat()
                except OSError:
                    continue
                recorded = self._seen.get(str(entry))
                if recorded and recorded.get("size") == info.st_size and recorded.get("mtime_ns") == info.st_mtime_ns:
                    skipped += 1
                else:
                    targets.append(entry)

            self._status = dict(
                running=True, total=len(targets), checked=0, quarantined=0, skipped=skipped, errors=[],
            )
            status = dict(self._status)

        Thread(target=self._run_check, args=(targets,), daemon=True).start()
        return True, status

    def _list_captures(self):
        base = Path(self._directory)
        if not base.is_dir():
            return []
        # Jen přímo ve složce, ne v incomplete/ ani jiných podsložkách.
        return [
            entry for entry in base.iterdir()
            if entry.is_file() and entry.suffix.lower() in _CAPTURE_SUFFIXES
        ]

    def _run_check(self, targets):
        quarantine_dir = self._quarantine_dir()
        try:
            for path in targets:
                try:
                    result = self._check_one(path, quarantine_dir)
                except Exception as e:
                    logging.exception("[handshake-validator] error checking %s", path.name)
                    with self._lock:
                        self._status["errors"].append(f"{path.name}: {e}")
                        self._status["checked"] += 1
                    continue

                try:
                    with self._lock:
                        self._status["checked"] += 1
                        if result == "quarantined":
                            self._status["quarantined"] += 1
                            self._seen.pop(str(path), None)
                        self._save_state()
                except Exception as e:
                    logging.exception(
                        "[handshake-validator] could not record result for %s", path.name
                    )
                    with self._lock:
                        self._status["errors"].append(f"{path.name}: state save failed: {e}")
        finally:
            # Ať selže cokoliv v průběhu, running se vždy vrátí na False.
            with self._lock:
                self._status["running"] = False

    def _check_one(self, path, quarantine_dir):
        """Vrátí 'valid' nebo 'quarantined'. Při chybě vyhodí výjimku."""
        if not path.is_file():
            raise RuntimeError("file disappeared before check")

        pre_stat = path.stat()

        with tempfile.TemporaryDirectory(prefix="handshake-validator-") as tmp_dir:
            hash_path = Path(tmp_dir) / "out.22000"
            try:
                result = subprocess.run(
                    [self._tool, "-o", str(hash_path), str(path)],
                    capture_output=True,
                    text=True,
                    timeout=self._timeout,
                )
            except subprocess.TimeoutExpired:
                raise RuntimeError(f"{self._tool} timed out")

            if result.returncode != 0:
                raise RuntimeError(f"{self._tool} exited {result.returncode}: {result.stderr.strip()}")

            post_stat = path.stat()
            if (post_stat.st_size, post_stat.st_mtime_ns) != (pre_stat.st_size, pre_stat.st_mtime_ns):
                # Bettercap do souboru znovu zapsal během kontroly.
                # Výsledek je zastaralý, zkusí se znovu příští běh.
                raise RuntimeError("file changed during check, skipped")

            valid = hash_path.exists() and hash_path.stat().st_size > 0

        if valid:
            with self._lock:
                self._seen[str(path)] = dict(size=post_stat.st_size, mtime_ns=post_stat.st_mtime_ns)
            return "valid"

        quarantine_dir.mkdir(exist_ok=True)
        self._quarantine(path, quarantine_dir / path.name)
        return "quarantined"

    def _quarantine(self, path, target):
        """Atomicky přesune `path` do `target`, pokud tam ještě nic není."""
        try:
            os.link(str(path), str(target))
        except FileExistsError:
            raise RuntimeError(f"{target.name} already in quarantine")
        except OSError as e:
            if e.errno == errno.EXDEV:
                if target.exists():
                    raise RuntimeError(f"{target.name} already in quarantine")
                shutil.move(str(path), str(target))
                return
            raise
        else:
            path.unlink()

    # --- quarantine listing / deletion -----------------------------------

    def _quarantine_dir(self):
        return Path(self._directory) / "incomplete"

    def _quarantine_files(self):
        directory = self._quarantine_dir()
        files = []
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    suffix = Path(entry.name).suffix.lower()
                    if suffix not in _CAPTURE_SUFFIXES:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    files.append(dict(
                        name=entry.name,
                        display_name=capture_display_name(entry.name),
                        format=suffix[1:],
                        modified_at=info.st_mtime_ns // 1_000_000,
                        size_bytes=info.st_size,
                    ))
        except FileNotFoundError:
            pass
        except OSError:
            return []

        files.sort(key=lambda f: (f["modified_at"], f["name"]), reverse=True)
        for f in files:
            f["modified"] = _format_timestamp(f["modified_at"])
        return files

    def _quarantine_list_response(self):
        files = [
            dict(
                name=f["name"], displayName=f["display_name"], format=f["format"],
                modifiedAt=f["modified_at"], sizeBytes=f["size_bytes"],
            )
            for f in self._quarantine_files()
        ]
        response = jsonify(files=files)
        response.headers["Cache-Control"] = "no-store"
        return response

    def _validate_name(self, name):
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            return None
        directory = self._quarantine_dir()
        target = directory / name
        try:
            resolved_target = target.resolve()
            resolved_dir = directory.resolve()
        except OSError:
            return None
        if resolved_target.parent != resolved_dir or not resolved_target.is_file():
            return None
        return resolved_target

    def _quarantine_delete(self, name):
        """Smaže soubor v karanténě. Vrátí True, pokud se povedlo."""
        resolved = self._validate_name(name)
        if resolved is None:
            return False
        try:
            resolved.unlink()
            return True
        except OSError:
            logging.exception("[handshake-validator] could not delete %s", name)
            return False

    def _quarantine_delete_response(self, request):
        name = request.args.get("name", "")
        resolved = self._validate_name(name)
        if resolved is None:
            abort(400 if name else 404)
        try:
            resolved.unlink()
        except OSError:
            logging.exception("[handshake-validator] could not delete %s", name)
            abort(500)
        response = jsonify(deleted=name)
        response.headers["Cache-Control"] = "no-store"
        return response


def _format_timestamp(modified_at_ms):
    from datetime import datetime
    return datetime.fromtimestamp(modified_at_ms / 1000).strftime("%Y-%m-%d %H:%M")