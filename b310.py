#!/usr/bin/env python3
"""
Huawei B310s-925 control tool (signal, restart, devices, traffic, SMS ...)

Setup (Windows CMD):
    pip install huawei-lte-api

Just run  python b310.py  for the interactive menu (press a key, B = back).

Direct commands (optional):
    python b310.py signal
    python b310.py watch --interval 3 --log signal.csv
    python b310.py info
    python b310.py devices
    python b310.py traffic
    python b310.py data off
    python b310.py data on
    python b310.py sms
    python b310.py reboot

Login details (so you never open the portal):
    set B310_IP=192.168.8.1
    set B310_USER=admin
    set B310_PASS=yourpassword
or pass --ip / --user / --password. If PASS is not set, it will ask.
"""
import argparse
import base64
import csv
import ctypes
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time
import webbrowser
from datetime import datetime
from getpass import getpass

from huawei_lte_api.Client import Client
from huawei_lte_api.Connection import Connection

try:  # older versions (1.x / 2.x)
    from huawei_lte_api.AuthorizedConnection import AuthorizedConnection
except ImportError:  # newer versions (3.x) - Connection handles login itself
    AuthorizedConnection = None

# ---------- helpers ----------

def num(value):
    """'-95dBm' -> -95.0 ; returns None if not parsable."""
    if value is None:
        return None
    m = re.search(r"-?\d+(\.\d+)?", str(value))
    return float(m.group()) if m else None


def rate(value, thresholds, labels):
    v = num(value)
    if v is None:
        return "?"
    for t, label in zip(thresholds, labels):
        if v >= t:
            return label
    return labels[-1]


def rate_rsrp(v):
    return rate(v, (-80, -90, -100, -999), ("Excellent", "Good", "Fair", "Poor"))


def rate_sinr(v):
    return rate(v, (20, 13, 0, -999), ("Excellent", "Good", "Fair", "Poor"))


def rate_rsrq(v):
    return rate(v, (-10, -15, -20, -999), ("Excellent", "Good", "Fair", "Poor"))


def human_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} PB"


def human_time(sec):
    sec = int(sec or 0)
    h, r = divmod(sec, 3600)
    m, s = divmod(r, 60)
    return f"{h}h {m}m {s}s"


def safe(fn, default=None):
    try:
        return fn()
    except Exception:
        return default


# ---------- encrypted config & security ----------

APP_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
CONFIG_FILE = os.path.join(APP_DIR, "b310_config.enc")
DEFAULT_PASSCODE = "8080"
_CONFIG_CACHE = None


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(data: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI (bound to current Windows user + machine)."""
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DATA_BLOB(len(data), buf)
    blob_out = _DATA_BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    """Decrypt bytes using Windows DPAPI."""
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DATA_BLOB(len(data), buf)
    blob_out = _DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _fallback_key() -> bytes:
    """Machine/user-scoped fallback key for non-Windows platforms."""
    seed = f"{os.getenv('USER', '')}|{os.getenv('HOME', '')}|{os.path.abspath(__file__)}".encode()
    return hashlib.sha256(seed).digest()


def _fallback_xor(data: bytes, nonce: bytes, key: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(data, out))


def _encrypt_blob(plaintext: bytes) -> bytes:
    if os.name == "nt":
        payload = b"DPAPI1:" + _dpapi_protect(plaintext)
    else:
        nonce = os.urandom(16)
        key = _fallback_key()
        ct = _fallback_xor(plaintext, nonce, key)
        tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
        payload = b"HMAC1:" + nonce + tag + ct
    return base64.b64encode(payload)


def _decrypt_blob(encoded: bytes) -> bytes:
    raw = base64.b64decode(encoded.strip())
    if raw.startswith(b"DPAPI1:") and os.name == "nt":
        return _dpapi_unprotect(raw[7:])
    if raw.startswith(b"HMAC1:"):
        body = raw[6:]
        nonce, tag, ct = body[:16], body[16:48], body[48:]
        key = _fallback_key()
        if not hmac.compare_digest(tag, hmac.new(key, nonce + ct, hashlib.sha256).digest()):
            raise ValueError("Integrity check failed")
        return _fallback_xor(ct, nonce, key)
    raise ValueError("Unsupported encrypted format")


def _hash_passcode(code: str, salt_hex: str = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), salt, 120_000)
    return salt.hex(), digest.hex()


def _default_config() -> dict:
    salt, h = _hash_passcode(DEFAULT_PASSCODE)
    return {
        "ip": "",
        "user": "",
        "password": "",
        "refresh_rate": 1.0,
        "auto_refresh": True,
        "wipe_on_exit": False,
        "signal_alert_rsrp": -100,
        "passcode_salt": salt,
        "passcode_hash": h,
    }


def load_config() -> dict:
    global _CONFIG_CACHE
    cfg = _default_config()
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "rb") as f:
                raw = f.read()
            if raw.strip():
                loaded = json.loads(_decrypt_blob(raw).decode("utf-8"))
                if isinstance(loaded, dict):
                    cfg.update(loaded)
        except Exception:
            pass
    _CONFIG_CACHE = cfg
    return cfg


def get_config() -> dict:
    return _CONFIG_CACHE if _CONFIG_CACHE is not None else load_config()


def save_config(cfg: dict):
    global _CONFIG_CACHE
    _CONFIG_CACHE = cfg
    blob = _encrypt_blob(json.dumps(cfg, separators=(",", ":")).encode("utf-8"))
    with open(CONFIG_FILE, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())


def verify_passcode(cfg: dict, code: str) -> bool:
    _, h = _hash_passcode(code, cfg.get("passcode_salt"))
    return hmac.compare_digest(h, cfg.get("passcode_hash", ""))


def wipe_credentials(cfg: dict = None):
    """Overwrite saved credentials on disk with random data, then reset credential fields."""
    if cfg is None:
        cfg = get_config()
    if os.path.exists(CONFIG_FILE):
        try:
            size = max(os.path.getsize(CONFIG_FILE), 256)
            with open(CONFIG_FILE, "r+b") as f:
                f.write(os.urandom(size))
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            pass
    cfg["ip"] = ""
    cfg["user"] = ""
    cfg["password"] = ""
    save_config(cfg)


def clear_env_credentials():
    for k in ("B310_IP", "B310_USER", "B310_PASS"):
        os.environ.pop(k, None)


# ---------- connection ----------

def _open_client(ip: str, user: str, pwd: str):
    if AuthorizedConnection is not None:
        conn = AuthorizedConnection(f"http://{user}:{pwd}@{ip}/")
    else:
        conn = Connection(f"http://{ip}/", username=user, password=pwd)
    return Client(conn), conn


def resolve_credentials(args):
    cfg = get_config()
    ip = args.ip or os.getenv("B310_IP") or cfg.get("ip") or "192.168.8.1"
    user = args.user or os.getenv("B310_USER") or cfg.get("user") or "admin"
    pwd = args.password or os.getenv("B310_PASS") or cfg.get("password")
    return ip, user, pwd


def detect_router_ip() -> str:
    """Auto-detect the default gateway IP (falls back to 192.168.8.1)."""
    try:
        if os.name == "nt":
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                text=True, timeout=3, stderr=subprocess.DEVNULL
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parts[2]):
                        return parts[2]
        else:
            out = subprocess.check_output(
                ["ip", "route", "show", "default"],
                text=True, timeout=3, stderr=subprocess.DEVNULL
            )
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return "192.168.8.1"


def first_time_setup():
    """Step-wise first-time setup wizard: auto-detect IP, ask username/password, save encrypted."""
    cfg = get_config()
    detected_ip = detect_router_ip()
    print("=" * 58)
    print("  Huawei B310s-925  |  First-Time Setup")
    print("=" * 58)
    print("\n  No saved credentials found. Let's set them up once;")
    print(f"  they will be encrypted in {os.path.basename(CONFIG_FILE)}.\n")

    ip = input(f"  Router IP [{detected_ip}]: ").strip() or detected_ip
    user = input("  Username [admin]: ").strip() or "admin"
    pwd = ""
    while not pwd:
        pwd = getpass("  Password (hidden): ")
        if not pwd:
            print("  [!] Password cannot be empty.")

    cfg["ip"] = ip
    cfg["user"] = user
    cfg["password"] = pwd
    save_config(cfg)
    print(f"\n  Saved encrypted credentials for {user}@{ip}. Connecting...\n")


def connect(args, interactive=False):
    cfg = get_config()
    has_cli_or_env = any([
        args.ip, args.user, args.password,
        os.getenv("B310_IP"), os.getenv("B310_USER"), os.getenv("B310_PASS"),
    ])
    if interactive and not has_cli_or_env and not cfg.get("password"):
        first_time_setup()

    while True:
        ip, user, pwd = resolve_credentials(args)
        if not pwd:
            pwd = getpass(f"Router password for {user}@{ip}: ")
        try:
            return _open_client(ip, user, pwd)
        except Exception as e:
            print(f"[!] Could not log in to {ip}: {e}")
            print("    Check IP/password. Also make sure no one else is logged in to the portal"
                  " (B310 allows limited sessions).")
            if not interactive:
                sys.exit(1)
            print("\n  [S] Open Settings   [R] Retry   [Q] Quit")
            k = wait_key()
            if k == "s":
                settings_screen(None)
                args.ip = args.user = args.password = None
            elif k == "q":
                sys.exit(0)


# ---------- commands ----------

def get_signal(client):
    return client.device.signal()


def print_signal(sig):
    rsrp, rsrq, sinr, rssi = (sig.get(k) for k in ("rsrp", "rsrq", "sinr", "rssi"))
    print(f"  RSRP : {rsrp:<10} {rate_rsrp(rsrp)}")
    print(f"  RSRQ : {rsrq:<10} {rate_rsrq(rsrq)}")
    print(f"  SINR : {sinr:<10} {rate_sinr(sinr)}")
    print(f"  RSSI : {rssi}")
    print(f"  Band : {sig.get('band')}   Cell ID: {sig.get('cell_id')}   PCI: {sig.get('pci')}")
    print(f"  BW   : DL {sig.get('dlbandwidth')} / UL {sig.get('ulbandwidth')}")


def cmd_signal(client, args):
    print("== Signal ==")
    print_signal(get_signal(client))


def cmd_watch(client, args):
    """Live signal monitor - good for aligning the router / antenna."""
    writer = fh = None
    if args.log:
        new = not os.path.exists(args.log)
        fh = open(args.log, "a", newline="")
        writer = csv.writer(fh)
        if new:
            writer.writerow(["time", "rsrp", "rsrq", "sinr", "rssi", "band", "cell_id"])
    print("Watching signal (Ctrl+C to stop)\n")
    try:
        while True:
            s = get_signal(client)
            now = datetime.now().strftime("%H:%M:%S")
            print(f"{now} | RSRP {s.get('rsrp'):>8} ({rate_rsrp(s.get('rsrp')):<9}) | "
                  f"SINR {s.get('sinr'):>6} ({rate_sinr(s.get('sinr')):<9}) | "
                  f"RSRQ {s.get('rsrq'):>6} | Band {s.get('band')}")
            if writer:
                writer.writerow([now, num(s.get("rsrp")), num(s.get("rsrq")),
                                 num(s.get("sinr")), num(s.get("rssi")),
                                 s.get("band"), s.get("cell_id")])
                fh.flush()
            time.sleep(args.interval if args.interval is not None else max(0.5, float(get_config().get("refresh_rate", 1.0))))
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        if fh:
            fh.close()


def cmd_info(client, args):
    print("== Device ==")
    info = safe(client.device.information, {})
    for k in ("DeviceName", "SerialNumber", "Imei", "HardwareVersion",
              "SoftwareVersion", "WebUIVersion", "MacAddress1", "WanIPAddress", "uptime"):
        if k in info:
            val = human_time(info[k]) if k == "uptime" else info[k]
            print(f"  {k:<16}: {val}")
    print("\n== Network ==")
    st = safe(client.monitoring.status, {})
    plmn = safe(client.net.current_plmn, {})
    print(f"  Operator   : {plmn.get('FullName') or plmn.get('ShortName')}")
    print(f"  Network    : {st.get('CurrentNetworkType')}  (signal bars: {st.get('SignalIcon')}/5)")
    print(f"  Connection : {st.get('ConnectionStatus')}")
    print(f"  WiFi users : {st.get('CurrentWifiUser')}")
    print(f"  Battery/LAN: {st.get('BatteryStatus', '-')}")
    print("\n== Signal ==")
    print_signal(get_signal(client))


def cmd_traffic(client, args):
    t = client.monitoring.traffic_statistics()
    print("== Traffic ==")
    print(f"  Current session : down {human_bytes(t.get('CurrentDownload'))}, "
          f"up {human_bytes(t.get('CurrentUpload'))}, time {human_time(t.get('CurrentConnectTime'))}")
    print(f"  Total           : down {human_bytes(t.get('TotalDownload'))}, "
          f"up {human_bytes(t.get('TotalUpload'))}")
    print(f"  Speed now       : down {human_bytes(t.get('CurrentDownloadRate'))}/s, "
          f"up {human_bytes(t.get('CurrentUploadRate'))}/s")
    month = safe(client.monitoring.month_statistics, {})
    if month:
        print(f"  This month      : down {human_bytes(month.get('CurrentMonthDownload'))}, "
              f"up {human_bytes(month.get('CurrentMonthUpload'))}")


def cmd_devices(client, args):
    print("== Connected devices ==")
    hosts = safe(client.wlan.host_list, {})
    items = (hosts.get("Hosts") or {}).get("Host") or []
    if isinstance(items, dict):
        items = [items]
    if not items:
        print("  (none found / not supported on this firmware)")
    for h in items:
        print(f"  {h.get('HostName', '?'):<22} {h.get('IpAddress', '?'):<15} {h.get('MacAddress', '?')}")


def cmd_data(client, args):
    if args.state:
        client.dial_up.set_mobile_dataswitch(1 if args.state == "on" else 0)
        time.sleep(2)
    cur = client.dial_up.mobile_dataswitch().get("dataswitch")
    print(f"Mobile data is {'ON' if str(cur) == '1' else 'OFF'}")


def cmd_sms(client, args):
    print("== Inbox ==")
    from huawei_lte_api.enums.sms import BoxTypeEnum
    box = client.sms.get_sms_list(1, BoxTypeEnum.LOCAL_INBOX, 20)   # page 1, inbox, 20 per page
    msgs = (box.get("Messages") or {}).get("Message") or []
    if isinstance(msgs, dict):
        msgs = [msgs]
    if not msgs:
        print("  (empty)")
    for m in msgs:
        print(f"  [{m.get('Date')}] {m.get('Phone')}: {m.get('Content')}")


def cmd_reboot(client, args):
    if not args.yes:
        if input("Reboot the router now? (y/N): ").lower() != "y":
            print("Cancelled.")
            return
    print(do_reboot(client))


def cmd_reconnect(client, args):
    """Soft reconnect (toggle mobile data) - quicker than a full reboot."""
    print("Toggling mobile data ...")
    client.dial_up.set_mobile_dataswitch(0)
    time.sleep(3)
    client.dial_up.set_mobile_dataswitch(1)
    print("Done. Data reconnecting.")


# ---------- interactive menu ----------

try:
    import msvcrt  # Windows only
except ImportError:
    msvcrt = None

BACK_KEYS = ("b", "\x1b", "\x08")  # B, Esc, Backspace
COLORS = {"Excellent": "\033[92m", "Good": "\033[92m", "Fair": "\033[93m", "Poor": "\033[91m"}
RESET = "\033[0m"
NET_TYPES = {"19": "4G LTE", "41": "4G LTE", "101": "4G LTE", "1011": "4G+ (CA)",
             "9": "3G HSPA+", "17": "3G HSPA+", "18": "3G HSPA+", "4": "3G WCDMA",
             "7": "3G HSPA", "5": "3G HSDPA", "3": "2G EDGE", "2": "2G GPRS", "1": "2G GSM"}


def paint(text, label):
    return f"{COLORS.get(label, '')}{text}{RESET}"


def bar(value, lo, hi, width=20):
    v = num(value)
    if v is None:
        return "?" * width
    frac = max(0.0, min(1.0, (v - lo) / (hi - lo)))
    filled = int(round(frac * width))
    return "█" * filled + "░" * (width - filled)


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def header(title):
    clear()
    print("=" * 58)
    print(f"  Huawei B310s-925  |  {title}")
    print("=" * 58)
    print()


def wait_key(timeout=None):
    """Wait for one key press (no Enter needed). Returns the key, or None on timeout."""
    if msvcrt is None:  # fallback for non-Windows
        if timeout:
            time.sleep(timeout)
            return None
        return input("> ").strip().lower()[:1]
    end = time.time() + timeout if timeout else None
    while True:
        if msvcrt.kbhit():
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):  # arrow / function keys
                msvcrt.getwch()
                continue
            return ch.lower()
        if end and time.time() >= end:
            return None
        time.sleep(0.05)


def screen(title, fn, client, live=0):
    """Show one screen. live=True/N -> auto refresh using Settings refresh_rate (A toggles ON/OFF).
    B/Esc/Backspace = back, R = refresh now."""
    cfg = get_config()
    auto = bool(live) and bool(cfg.get("auto_refresh", True))
    while True:
        interval = max(0.5, float(get_config().get("refresh_rate", 1.0)))
        header(title)
        try:
            fn(client)
        except Exception as e:
            print(f"  [!] Error: {e}")
        print("\n" + "-" * 58)
        if live:
            print(f"  [B] Back   [R] Refresh   [A] Auto-refresh: {'ON' if auto else 'OFF'} ({interval:g}s)")
        else:
            print("  [B] Back   [R] Refresh")
        key = wait_key(interval if auto else None)
        if key in BACK_KEYS:
            return
        if key == "a" and live:
            auto = not auto


def draw_dashboard(client):
    sig = safe(lambda: get_signal(client), {}) or {}
    st = safe(client.monitoring.status, {}) or {}
    tr = safe(client.monitoring.traffic_statistics, {}) or {}
    plmn = safe(client.net.current_plmn, {}) or {}
    sw = safe(client.dial_up.mobile_dataswitch, {}) or {}
    info = safe(client.device.information, {}) or {}
    month = safe(client.monitoring.month_statistics, {}) or {}
    hosts = safe(client.wlan.host_list, {}) or {}
    items = (hosts.get("Hosts") or {}).get("Host") or []
    if isinstance(items, dict):
        items = [items]

    rl, sl, ql = rate_rsrp(sig.get("rsrp")), rate_sinr(sig.get("sinr")), rate_rsrq(sig.get("rsrq"))
    net = st.get("CurrentNetworkTypeEx") or st.get("CurrentNetworkType")
    conn = {"901": "Connected", "900": "Connecting", "902": "Disconnected"}.get(
        str(st.get("ConnectionStatus")), st.get("ConnectionStatus"))

    print(f"  Operator    : {plmn.get('FullName') or plmn.get('ShortName') or '?'}")
    print(f"  Network     : {NET_TYPES.get(str(net), net)}    Band: {sig.get('band')}    Cell: {sig.get('cell_id')}    PCI: {sig.get('pci')}")
    print(f"  Internet    : {conn}    Mobile data: {'ON' if str(sw.get('dataswitch')) == '1' else 'OFF'}")
    if info.get("WanIPAddress") or info.get("uptime"):
        print(f"  WAN IP      : {info.get('WanIPAddress') or '?'}    Uptime: {human_time(info.get('uptime'))}")
    print()
    print(f"  RSRP  {paint(bar(sig.get('rsrp'), -120, -70), rl)}  {sig.get('rsrp'):<8} {paint(rl, rl)}")
    print(f"  SINR  {paint(bar(sig.get('sinr'), -5, 30), sl)}  {sig.get('sinr'):<8} {paint(sl, sl)}")
    print(f"  RSRQ  {paint(bar(sig.get('rsrq'), -20, -3), ql)}  {sig.get('rsrq'):<8} {paint(ql, ql)}")
    threshold = get_config().get("signal_alert_rsrp", -100)
    rsrp_val = num(sig.get("rsrp"))
    if threshold and rsrp_val is not None and rsrp_val < threshold:
        print(paint(f"  [!] Signal alert: RSRP {rsrp_val:g} dBm is below {threshold} dBm", "Poor"))
    print()
    print(f"  Speed       : down {human_bytes(tr.get('CurrentDownloadRate'))}/s   up {human_bytes(tr.get('CurrentUploadRate'))}/s")
    print(f"  Session     : down {human_bytes(tr.get('CurrentDownload'))}   up {human_bytes(tr.get('CurrentUpload'))}   ({human_time(tr.get('CurrentConnectTime'))})")
    if month:
        print(f"  This month  : down {human_bytes(month.get('CurrentMonthDownload'))}   up {human_bytes(month.get('CurrentMonthUpload'))}")
    print(f"  Devices     : {len(items) if items else st.get('CurrentWifiUser', '?')} connected")


def make_monitor():
    """Live signal screen with history + min/max (good for aligning the router)."""
    history, lo, hi = [], [None], [None]

    def draw(client):
        s = get_signal(client)
        r = num(s.get("rsrp"))
        if r is not None:
            lo[0] = r if lo[0] is None else min(lo[0], r)
            hi[0] = r if hi[0] is None else max(hi[0], r)
        label = rate_rsrp(s.get("rsrp"))
        history.append(f"{datetime.now():%H:%M:%S}  RSRP {s.get('rsrp'):>8}  SINR {s.get('sinr'):>6}  {label}")
        del history[:-12]
        print(f"  RSRP  {paint(bar(s.get('rsrp'), -120, -70, 30), label)}  {s.get('rsrp')}  {paint(label, label)}")
        print(f"  SINR  {s.get('sinr')}    RSRQ {s.get('rsrq')}    Band {s.get('band')}    Cell {s.get('cell_id')}")
        print(f"  RSRP min {lo[0]}   max {hi[0]}\n")
        for line in history:
            print("   " + line)

    return draw


def data_screen(client):
    while True:
        header("Mobile data")
        try:
            cur = str(client.dial_up.mobile_dataswitch().get("dataswitch"))
            print(f"  Mobile data is currently: {'ON' if cur == '1' else 'OFF'}")
        except Exception as e:
            print(f"  [!] {e}")
            cur = None
        print("\n" + "-" * 58)
        print("  [T] Toggle ON/OFF    [B] Back")
        k = wait_key()
        if k in BACK_KEYS:
            return
        if k == "t" and cur is not None:
            client.dial_up.set_mobile_dataswitch(0 if cur == "1" else 1)
            time.sleep(2)


def confirm_action(title, question, action):
    """Ask Y/N, run action. Returns True if it was executed."""
    header(title)
    print(f"  {question}\n")
    print("  [Y] Yes      [N] No / Back")
    if wait_key() != "y":
        return False
    ok = True
    try:
        res = action()
        print("\n  " + (res if isinstance(res, str) else "Done."))
    except Exception as e:
        ok = False
        print(f"\n  [!] Failed: {type(e).__name__}: {e}")
    print("\n  Press any key...")
    wait_key()
    return ok


def do_reboot(client):
    """Send reboot. The router often drops the connection while rebooting - that counts as success."""
    try:
        if hasattr(client.device, "reboot"):          # older library versions
            res = client.device.reboot()
        else:                                          # huawei-lte-api 3.x
            from huawei_lte_api.enums.device import ControlModeEnum
            res = client.device.set_control(ControlModeEnum.REBOOT)
    except Exception as e:
        name, text = type(e).__name__, str(e)
        if (any(k in name for k in ("ConnectionError", "RemoteDisconnected", "ReadTimeout", "ConnectionReset"))
                or "Connection aborted" in text or "Connection reset" in text):
            return "Router closed the connection - it is most likely rebooting now."
        if "100003" in text or "right" in text.lower():
            raise RuntimeError(f"No permission ({text}). Use the 'admin' account: set B310_USER=admin")
        raise
    return f"Reboot command sent (router replied: {res}). Wait 1-2 minutes."


def do_reconnect(client):
    client.dial_up.set_mobile_dataswitch(0)
    time.sleep(3)
    client.dial_up.set_mobile_dataswitch(1)


def _mask_val(val: str, revealed: bool) -> str:
    if revealed:
        return val if val else "(not set)"
    return "***" if val else "(not set)"


def settings_screen(client_ref=None):
    """Interactive settings menu. Stays in settings until Back is pressed."""
    revealed = False
    status = ""
    while True:
        cfg = get_config()
        header("Settings")
        print(f"  Encrypted file: {os.path.basename(CONFIG_FILE)}\n")
        print(f"  [1] set B310_IP   = {_mask_val(cfg.get('ip', ''), revealed)}")
        print(f"  [2] set B310_USER = {_mask_val(cfg.get('user', ''), revealed)}")
        print(f"  [3] set B310_PASS = {_mask_val(cfg.get('password', ''), revealed)}")
        print()
        rate_val = float(cfg.get("refresh_rate", 1.0))
        thresh = cfg.get("signal_alert_rsrp", -100)
        print(f"  [4] Auto-refresh rate    : {rate_val:g}s (all live screens)")
        print(f"  [5] Auto-refresh default : {'ON' if cfg.get('auto_refresh', True) else 'OFF'}")
        print(f"  [6] Wipe creds on exit   : {'ON' if cfg.get('wipe_on_exit', False) else 'OFF'}")
        print(f"  [7] RSRP alert threshold : {f'{thresh} dBm' if thresh else 'OFF'}")
        print()
        print(f"  [V] {'Hide credentials' if revealed else 'Reveal credentials (passcode required)'}")
        print("  [P] Change passcode")
        print("  [T] Test / Reconnect with saved credentials")
        print("  [X] Wipe saved credentials now")
        if status:
            print(f"\n  >> {status}")
            status = ""
        print("\n" + "-" * 58)
        print("  [B] Back")
        k = wait_key()
        if k in BACK_KEYS:
            return
        if k == "1":
            val = input("\n  Enter B310_IP (blank to cancel): ").strip()
            if val:
                cfg["ip"] = val
                save_config(cfg)
                status = "B310_IP saved to encrypted config."
            else:
                status = "B310_IP unchanged."
        elif k == "2":
            val = input("\n  Enter B310_USER (blank to cancel): ").strip()
            if val:
                cfg["user"] = val
                save_config(cfg)
                status = "B310_USER saved to encrypted config."
            else:
                status = "B310_USER unchanged."
        elif k == "3":
            val = getpass("\n  Enter B310_PASS (hidden, blank to cancel): ")
            if val:
                cfg["password"] = val
                save_config(cfg)
                status = "B310_PASS saved to encrypted config."
            else:
                status = "B310_PASS unchanged."
        elif k == "4":
            raw = input(f"\n  Enter auto-refresh rate in seconds (e.g. 1, 2, 5; current {rate_val:g}s): ").strip()
            if not raw:
                status = "Auto-refresh rate unchanged."
            else:
                m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(?:s|sec|secs|seconds?)?\s*", raw, re.IGNORECASE)
                if not m:
                    status = "[!] Invalid number. Example: 2 or 2.5"
                else:
                    v = float(m.group(1))
                    if v < 0.5:
                        status = "[!] Minimum refresh rate is 0.5s."
                    else:
                        cfg["refresh_rate"] = v
                        save_config(cfg)
                        status = f"Auto-refresh rate updated to {v:g}s."
        elif k == "5":
            cfg["auto_refresh"] = not cfg.get("auto_refresh", True)
            save_config(cfg)
            status = f"Auto-refresh default: {'ON' if cfg['auto_refresh'] else 'OFF'}."
        elif k == "6":
            cfg["wipe_on_exit"] = not cfg.get("wipe_on_exit", False)
            save_config(cfg)
            status = f"Wipe credentials on exit: {'ON' if cfg['wipe_on_exit'] else 'OFF'}."
        elif k == "7":
            raw = input("\n  Enter RSRP alert threshold in dBm (e.g. -100, or 0 to disable): ").strip()
            try:
                v = int(raw)
                cfg["signal_alert_rsrp"] = v
                save_config(cfg)
                status = f"RSRP alert threshold set to {f'{v} dBm' if v else 'OFF'}."
            except ValueError:
                status = "[!] Invalid integer."
        elif k == "v":
            if revealed:
                revealed = False
                status = "Credentials hidden."
            else:
                code = getpass("\n  Enter passcode to reveal: ")
                if verify_passcode(cfg, code):
                    revealed = True
                    status = "Credentials revealed (will auto-hide on exit)."
                else:
                    status = "[!] Incorrect passcode."
        elif k == "p":
            cur = getpass("\n  Enter current passcode: ")
            if not verify_passcode(cfg, cur):
                status = "[!] Incorrect current passcode. Passcode NOT changed."
            else:
                new1 = getpass("  Enter new passcode: ")
                if not new1:
                    status = "[!] Passcode cannot be empty."
                else:
                    new2 = getpass("  Confirm new passcode: ")
                    if new1 != new2:
                        status = "[!] Passcodes do not match."
                    else:
                        salt, h = _hash_passcode(new1)
                        cfg["passcode_salt"] = salt
                        cfg["passcode_hash"] = h
                        save_config(cfg)
                        status = "Passcode updated successfully."
        elif k == "t":
            ip = cfg.get("ip") or "192.168.8.1"
            user = cfg.get("user") or "admin"
            pwd = cfg.get("password") or ""
            if not pwd:
                status = "[!] B310_PASS is not set yet."
            else:
                try:
                    t0 = time.perf_counter()
                    new_client, _ = _open_client(ip, user, pwd)
                    safe(new_client.device.signal)
                    ms = (time.perf_counter() - t0) * 1000
                    if client_ref is not None:
                        safe(client_ref[0].user.logout)
                        client_ref[0] = new_client
                    else:
                        safe(new_client.user.logout)
                    status = f"Connected to {user}@{ip} ({ms:.0f} ms)."
                except Exception as e:
                    status = f"[!] Connection failed: {e}"
        elif k == "x":
            if input("\n  Wipe saved IP, USER, and PASS now? (y/N): ").strip().lower() == "y":
                wipe_credentials(cfg)
                revealed = False
                status = "Saved credentials wiped and overwritten."


def _adv_csv_logger(client):
    header("Live Signal CSV Logger")
    default_name = f"b310_signal_{datetime.now():%Y%m%d_%H%M%S}.csv"
    path = input(f"  CSV filename (default: {default_name}): ").strip() or default_name
    interval = max(0.5, float(get_config().get("refresh_rate", 1.0)))
    new = not os.path.exists(path)
    print(f"\n  Logging every {interval:g}s to {path} (press any key to stop)...\n")
    with open(path, "a", newline="") as fh:
        writer = csv.writer(fh)
        if new:
            writer.writerow(["time", "rsrp", "rsrq", "sinr", "rssi", "band", "cell_id"])
        while True:
            try:
                s = get_signal(client)
                now = datetime.now().strftime("%H:%M:%S")
                print(f"  {now} | RSRP {s.get('rsrp'):>8} | SINR {s.get('sinr'):>6} | Band {s.get('band')}")
                writer.writerow([now, num(s.get("rsrp")), num(s.get("rsrq")),
                                 num(s.get("sinr")), num(s.get("rssi")),
                                 s.get("band"), s.get("cell_id")])
                fh.flush()
            except Exception as e:
                print(f"  [!] {e}")
            if wait_key(interval) is not None:
                break
    print("\n  Logging stopped. Press any key...")
    wait_key()


def _adv_network_mode(client):
    header("Network Mode")
    print("  [1] Auto (4G/3G/2G)")
    print("  [2] 4G LTE Only")
    print("  [3] 3G Only")
    print("\n  [B] Back")
    k = wait_key()
    modes = {"1": "00", "2": "03", "3": "02"}
    if k not in modes:
        return
    try:
        client.net.set_net_mode("03FFFFFF", "2", modes[k])
        print("\n  Network mode updated.")
    except Exception as e:
        print(f"\n  [!] Failed (may require admin or differ on firmware): {e}")
    print("  Press any key...")
    wait_key()


def _adv_send_sms(client):
    header("Send SMS")
    phone = input("  Recipient number: ").strip()
    if not phone:
        return
    msg = input("  Message text: ").strip()
    if not msg:
        return
    if input(f"\n  Send SMS to {phone}? (y/N): ").strip().lower() != "y":
        return
    try:
        client.sms.send_sms([phone], msg)
        print("\n  SMS sent.")
    except Exception as e:
        print(f"\n  [!] Failed: {e}")
    print("  Press any key...")
    wait_key()


def _adv_latency(client):
    header("Router Latency Check")
    times = []
    for i in range(5):
        t0 = time.perf_counter()
        try:
            client.device.signal()
            ms = (time.perf_counter() - t0) * 1000
            times.append(ms)
            print(f"  Ping {i + 1}: {ms:.1f} ms")
        except Exception as e:
            print(f"  Ping {i + 1}: Error ({e})")
        time.sleep(0.3)
    if times:
        print(f"\n  Avg: {sum(times)/len(times):.1f} ms  Min: {min(times):.1f} ms  Max: {max(times):.1f} ms")
    print("\n  Press any key...")
    wait_key()


def advanced_menu(client):
    while True:
        header("Advanced tools")
        print("    [1]  Live signal CSV logger")
        print("    [2]  Network mode (Auto / 4G Only / 3G Only)")
        print("    [3]  Send SMS")
        print("    [4]  Router API latency check")
        print("\n" + "-" * 58)
        print("  [B] Back")
        k = wait_key()
        if k in BACK_KEYS:
            return
        if k == "1":
            _adv_csv_logger(client)
        elif k == "2":
            _adv_network_mode(client)
        elif k == "3":
            _adv_send_sms(client)
        elif k == "4":
            _adv_latency(client)


DEV_NAME = "Malinda AKA Neroousl"
DEV_LINKEDIN = "https://www.linkedin.com/in/malinda-vitharana-b91255224/"


def about_screen():
    while True:
        header("About Developer")
        print(f"  Developer : {DEV_NAME}")
        print(f"  LinkedIn  : {DEV_LINKEDIN}")
        print("  Project   : Huawei B310s-925 Control Tool")
        print("\n" + "-" * 58)
        print("  [O] Open LinkedIn in browser    [B] Back")
        k = wait_key()
        if k in BACK_KEYS:
            return
        if k == "o":
            webbrowser.open(DEV_LINKEDIN)


def menu(client_ref):
    os.system("")  # enables colors in Windows CMD
    while True:
        client = client_ref[0]
        rate_val = max(0.5, float(get_config().get("refresh_rate", 1.0)))
        items = [
            ("1", f"Dashboard (live, {rate_val:g}s)", lambda: screen("Dashboard", draw_dashboard, client, live=True)),
            ("2", f"Signal strength (live, {rate_val:g}s)", lambda: screen("Signal", lambda c: cmd_signal(c, None), client, live=True)),
            ("3", f"Signal monitor (live, {rate_val:g}s)", lambda: screen("Signal monitor", make_monitor(), client, live=True)),
            ("4", "Device & network info", lambda: screen("Info", lambda c: cmd_info(c, None), client)),
            ("5", f"Data usage / speed (live, {rate_val:g}s)", lambda: screen("Traffic", lambda c: cmd_traffic(c, None), client, live=True)),
            ("6", "Connected devices", lambda: screen("Devices", lambda c: cmd_devices(c, None), client)),
            ("7", "Mobile data ON / OFF", lambda: data_screen(client)),
            ("8", "SMS inbox", lambda: screen("SMS", lambda c: cmd_sms(c, None), client)),
            ("9", "Reconnect (soft)", lambda: confirm_action(
                "Reconnect", "Toggle mobile data now? (internet drops for a few sec)",
                lambda: do_reconnect(client))),
            ("a", "Advanced tools", lambda: advanced_menu(client)),
            ("s", f"Settings (refresh: {rate_val:g}s)", lambda: settings_screen(client_ref)),
            ("d", "About developer", about_screen),
            ("r", "Reboot router", lambda: "exit" if confirm_action(
                "Reboot", "Restart the router now? WiFi will drop for 1-2 minutes.",
                lambda: do_reboot(client)) else None),
            ("q", "Quit", None),
        ]
        header("Main menu")
        for key, label, _ in items:
            print(f"    [{key.upper()}]  {label}")
        print("\n" + "-" * 58)
        print(f"  Dev: {DEV_NAME}  |  [D] Contact / LinkedIn")
        print("  Press a key to select...")
        k = wait_key()
        if k == "q":
            clear()
            print("Bye!")
            return
        for key, _, action in items:
            if k == key and action:
                if action() == "exit":
                    clear()
                    print("Router is rebooting. Bye!")
                    return


# ---------- main ----------

def main():
    load_config()
    p = argparse.ArgumentParser(description="Huawei B310s-925 control tool")
    p.add_argument("--ip")
    p.add_argument("--user")
    p.add_argument("--password")
    sub = p.add_subparsers(dest="cmd")  # no command = interactive menu

    sub.add_parser("signal", help="show signal strength")
    w = sub.add_parser("watch", help="live signal monitor")
    w.add_argument("--interval", type=float, default=None)
    w.add_argument("--log", help="append readings to this CSV file")
    sub.add_parser("info", help="device + network + signal summary")
    sub.add_parser("traffic", help="data usage and speed")
    sub.add_parser("devices", help="connected devices")
    d = sub.add_parser("data", help="mobile data on/off/status")
    d.add_argument("state", nargs="?", choices=["on", "off"])
    sub.add_parser("sms", help="read inbox")
    r = sub.add_parser("reboot", help="restart router")
    r.add_argument("-y", "--yes", action="store_true", help="skip confirmation")
    sub.add_parser("reconnect", help="toggle mobile data (soft reconnect)")

    args = p.parse_args()
    client, conn = connect(args, interactive=(args.cmd is None))
    client_ref = [client]
    cmds = {
        "signal": cmd_signal, "watch": cmd_watch, "info": cmd_info,
        "traffic": cmd_traffic, "devices": cmd_devices, "data": cmd_data,
        "sms": cmd_sms, "reboot": cmd_reboot, "reconnect": cmd_reconnect,
    }
    try:
        if args.cmd is None:
            menu(client_ref)
        else:
            cmds[args.cmd](client_ref[0], args)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"[!] {args.cmd} failed: {e}")
    finally:
        safe(client_ref[0].user.logout)
        clear_env_credentials()
        if get_config().get("wipe_on_exit", False):
            wipe_credentials()


if __name__ == "__main__":
    main()
