"""On-demand Linux GPU process snapshot. No writes or third-party imports."""
import base64
from functools import lru_cache
import json
import os
import pwd
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PROC = "/proc"
PANE_FORMAT = "#{pid} #{session_id} #{window_index} #{pane_index} #{pane_id} #{pane_pid} #{session_name}"
FRAME = 2400
MAX_FRAMES = 16


def clean(value):
    return "".join(c for c in value if c.isprintable()).strip()[:72]


def command(argv, seconds):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=dict(os.environ, LC_ALL="C"), timeout=seconds, check=True)
    if len(result.stdout) > 8388608:
        raise ValueError("large response")
    return result.stdout


def read_panes():
    panes = {}
    try:
        raw = command(["tmux", "list-panes", "-a", "-F", PANE_FORMAT], 0.8)
    except (OSError, subprocess.SubprocessError, ValueError):
        return panes
    for line in raw.decode("utf-8", "replace").splitlines():
        match = re.fullmatch(r"(\d+) \$(\d+) (\d+) (\d+) %(\d+) (\d+) (.+)", line)
        if not match:
            continue
        server, sid, window, pane, pane_id, root = map(int, match.groups()[:6])
        # A linked window may have multiple session owners. Do not guess.
        panes[root] = None if root in panes else dict(
            server=server, session=sid, window=window, pane=pane, paneID=pane_id,
            root=root, name=clean(match.group(7)) or "$" + str(sid))
    return panes


def info(pid):
    path = os.path.join(PROC, str(pid))
    with open(path + "/stat", "rb") as f:
        fields = f.read(8192).rsplit(b") ", 1)[1].split()
    return os.stat(path).st_uid, int(fields[1]), int(fields[19])


def find_pane(pid, panes, first, cache):
    current = first
    for _ in range(48):
        if current[0] != os.geteuid():
            break
        if pid in panes:
            return panes[pid]
        pid = current[1]
        if pid < 2:
            break
        if pid not in cache:
            cache[pid] = info(pid)
        parent = cache[pid]
        if parent[2] > current[2]:
            break
        current = parent
    return None


def script_name(pid, binary):
    # Never send an argv vector, paths, arbitrary module arguments or environment.
    if not re.fullmatch(r"python(?:[0-9.]+)?|pythonw|torchrun|bash|sh", binary):
        return ""
    with open(os.path.join(PROC, str(pid), "cmdline"), "rb") as f:
        args = f.read(4096).split(b"\0")[1:32]
    for arg in args:
        if arg in (b"-c", b"-m", b"-"):
            break
        if arg.startswith(b"-"):
            continue
        name = os.path.basename(arg).decode("utf-8", "replace")
        return clean(name) if re.fullmatch(r"[\w .+@-]+\.(py|sh|pyw)", name) else ""
    return ""


@lru_cache(maxsize=256)
def username(uid):
    # One invocation per snapshot. Avoid repeated directory-service lookups.
    try:
        name = pwd.getpwuid(uid).pw_name
        if name and len(name) <= 72 and name == clean(name):
            return name
    except (KeyError, OSError, UnicodeError):
        pass
    return "UID " + str(uid)


def enrich(pid, binary, panes, cache, uptime, ticks, *, detail=True, hints=None):
    """Only omit fields if this connection has an exact matching lifetime."""
    try:
        first = info(pid)
        uid, parent, start = first
        path = os.path.join(PROC, str(pid))
        if uid == os.geteuid():
            # Do not attribute a host GPU PID to a different container process.
            exe = os.path.basename(os.readlink(path + "/exe"))
            if not binary or (exe != binary and not all(
                    re.fullmatch(r"python[0-9.]*", x) for x in (exe, binary))):
                return {}
        key = "{}-{}-{}-{}".format(pid, start, uid, parent)
        prior = (hints or {}).get(key)
        result = dict(lifetime=key)
        if not prior:
            result["owner"] = username(uid)
        # Never inspect another account's command line, parent tree or tmux.
        if uid == os.geteuid() and detail and prior != "t":
            result["checked"] = True
            if prior != "r":
                result["seconds"] = max(0, int(uptime - start / ticks))
                try:
                    result["script"] = script_name(pid, binary)
                except OSError:
                    pass
            if panes is None:
                if "panes" not in cache:
                    cache["panes"] = read_panes()
                panes = cache["panes"]
            if panes:
                try:
                    result["target"] = find_pane(pid, panes, first, cache)
                except (OSError, IndexError, ValueError):
                    pass
        return result if info(pid) == first else {}
    except (OSError, IndexError, ValueError):
        return {}


def metrics(device):
    # Preserve the driver's original CSV GPU index on the Mac. UUID is the join key.
    def number(paths, unit):
        for path in paths:
            raw = device.findtext(path, "").strip()
            value = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*" + unit, raw)
            if value:
                return value.group(1)
        return "N/A"

    power = ("gpu_power_readings/", "power_readings/")
    draw = tuple(p + tag for tag in ("average_power_draw", "power_draw", "instant_power_draw")
                 for p in power)
    limit = tuple(p + tag for tag in ("current_power_limit", "power_limit", "enforced_power_limit")
                  for p in power)
    fields = [number(["fb_memory_usage/" + k], "MiB") for k in ("used", "total", "free")]
    fields += [number(["utilization/gpu_util"], "%"), number(["temperature/gpu_temp"], "C"),
               number(draw, "W"), number(limit, "W")]
    mig = device.findtext("mig_mode/current_mig", "").strip()
    return ",".join(fields + [mig if mig in ("Enabled", "Disabled") else "N/A"])


def collect(detail=True, hints=None, layered=False):
    xml = ET.fromstring(command(["nvidia-smi", "-q", "-x"], 4))
    if xml.tag != "nvidia_smi_log" or not xml.findall("gpu"):
        raise ValueError("missing GPU report")
    rows, unavailable, devices, known, cache = [], [], {}, {}, {}
    try:
        with open(PROC + "/uptime") as f:
            uptime = float(f.readline().split()[0])
        ticks = os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        uptime = None
    for device in xml.findall("gpu"):
        uuid = device.findtext("uuid", "").strip()
        if not re.fullmatch(r"GPU-[a-fA-F0-9-]{4,48}", uuid) or uuid in devices:
            raise ValueError("invalid GPU identifier")
        devices[uuid] = metrics(device) if layered else ""
        group = device.find("processes")
        if group is None or (group.text or "").strip():
            unavailable.append(uuid)
            continue
        for proc in group.findall("process_info"):
            pid = proc.findtext("pid", "").strip()
            if not pid.isdecimal() or int(pid) <= 0:
                unavailable.append(uuid)
                continue
            pid = int(pid)
            binary = clean(os.path.basename(proc.findtext("process_name", "").strip()))
            if binary in ("N/A", "A"):
                binary = ""
            if pid not in known:
                known[pid] = (enrich(pid, binary, None, cache, uptime, ticks,
                                     detail=detail, hints=hints) if uptime is not None else {})
            mem = re.fullmatch(r"(\d+)\s*MiB", proc.findtext("used_memory", "").strip())
            kind = proc.findtext("type", "").strip()
            rows.append(dict(gpu=uuid, pid=pid, binary=binary or "—",
                             kind=kind if kind in ("C", "G", "C+G", "M", "M+C", "O") else "?",
                             memory=int(mem.group(1)) if mem else None, **known[pid]))
    rows.sort(key=lambda r: -(r["memory"] or 0))
    report = dict(rows=rows, unavailable=sorted(set(unavailable)), truncated=False)
    if layered:
        report["metrics"] = devices
    return report


def decode_request(request):
    if not request:
        return True, {}
    if len(request) > 2400 or request.split(",", 1)[0] not in ("s", "d"):
        raise ValueError("bad snapshot mode")
    hints = {}
    for entry in request.split(",")[1:]:
        if not re.fullmatch(r"[ptr]\d{1,10}-\d{1,20}-\d{1,10}-\d{1,10}", entry):
            raise ValueError("bad cache key")
        hints[entry[1:]] = entry[0]
    return request[0] == "d", hints



def encode(report):
    rows = report["rows"]
    while True:
        data = base64.b64encode(json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode())
        if len(data) <= FRAME * MAX_FRAMES:
            return data
        if not rows:
            raise ValueError("oversize report")
        report["truncated"] = True
        del rows[max(0, int(len(rows) * 0.85)):]


def main(token, request=""):
    if not re.fullmatch("[a-f0-9]{32}", token):
        return
    try:
        detail, hints = decode_request(request)
        data = encode(collect(detail, hints, bool(request)))
    except (OSError, subprocess.SubprocessError, ET.ParseError, ValueError, IndexError):
        data = b"error"
    chunks = [data[i:i+FRAME] for i in range(0, len(data), FRAME)]
    for n, block in enumerate(chunks, 1):
        # Each frame fits in a single Linux PIPE_BUF write beside the health checks.
        header = "FYL_GPU_TASKS {} {} {} ".format(token, n, len(chunks))
        os.write(1, header.encode("ascii") + block + b"\n")
        if n < len(chunks):
            time.sleep(0.025)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")
