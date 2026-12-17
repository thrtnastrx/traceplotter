"""Open an SSH2 session in the local SecureCRT app."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SECURECRT_APP = Path("/Applications/SecureCRT.app")
DEFAULT_SECURECRT_BINARY = DEFAULT_SECURECRT_APP / "Contents" / "MacOS" / "SecureCRT"

TAB_NAME_HOST = "host"
TAB_NAME_HOSTNAME = "hostname"
TAB_NAME_BOTH = "both"
TAB_NAME_CHOICES = (TAB_NAME_HOST, TAB_NAME_HOSTNAME, TAB_NAME_BOTH)

_HOST_RE = re.compile(r"[A-Za-z0-9._:-]+")


@dataclass(frozen=True)
class SecureCRTLaunchOptions:
    """Preferences for ad-hoc SecureCRT SSH2 sessions."""

    path: str = str(DEFAULT_SECURECRT_APP)
    new_tab: bool = True
    username: str = ""
    port: int = 22
    tab_name_mode: str = TAB_NAME_HOST
    accept_host_keys: bool = False

    def normalized(self) -> SecureCRTLaunchOptions:
        mode = self.tab_name_mode if self.tab_name_mode in TAB_NAME_CHOICES else TAB_NAME_HOST
        port = int(self.port)
        if port < 1 or port > 65535:
            port = 22
        return SecureCRTLaunchOptions(
            path=(self.path or str(DEFAULT_SECURECRT_APP)).strip() or str(DEFAULT_SECURECRT_APP),
            new_tab=bool(self.new_tab),
            username=(self.username or "").strip(),
            port=port,
            tab_name_mode=mode,
            accept_host_keys=bool(self.accept_host_keys),
        )


def is_securecrt_host(value: str) -> bool:
    """True for an IPv4 address or a simple hostname SecureCRT can dial."""
    text = value.strip()
    if not text or text == "*":
        return False
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return bool(_HOST_RE.fullmatch(text))


def resolve_securecrt_binary(path: str | Path | None = None) -> Path | None:
    """Resolve a .app bundle or direct binary path to the SecureCRT executable."""
    raw = Path(path or DEFAULT_SECURECRT_APP).expanduser()
    if raw.is_dir() and raw.suffix == ".app":
        candidate = raw / "Contents" / "MacOS" / "SecureCRT"
        return candidate if candidate.is_file() else None
    if raw.is_file():
        return raw
    # Allow selecting the app name without verifying until launch time in tests.
    if str(raw).endswith(".app"):
        candidate = raw / "Contents" / "MacOS" / "SecureCRT"
        return candidate
    return raw if raw.suffix == "" else None


def session_tab_name(
    host: str,
    *,
    hostname: str = "",
    mode: str = TAB_NAME_HOST,
) -> str:
    """Build the SecureCRT tab label for an ad-hoc session."""
    target = host.strip()
    name = (hostname or "").strip()
    if name == target:
        name = ""
    chosen = mode if mode in TAB_NAME_CHOICES else TAB_NAME_HOST
    if chosen == TAB_NAME_HOSTNAME and name:
        return name
    if chosen == TAB_NAME_BOTH and name:
        return f"{target} ({name})"
    return target


def securecrt_ssh_command(
    host: str,
    options: SecureCRTLaunchOptions | None = None,
    *,
    hostname: str = "",
) -> list[str]:
    """Build argv for SecureCRT ad-hoc SSH2. ``/T`` and ``/N`` precede ``/SSH2``."""
    opts = (options or SecureCRTLaunchOptions()).normalized()
    target = host.strip()
    if not is_securecrt_host(target):
        raise ValueError(f"Not a SecureCRT host: {host!r}")
    binary = resolve_securecrt_binary(opts.path)
    if binary is None:
        raise ValueError(f"SecureCRT executable not found: {opts.path}")
    args: list[str] = [str(binary)]
    if opts.new_tab:
        args.append("/T")
    tab = session_tab_name(target, hostname=hostname, mode=opts.tab_name_mode)
    if tab:
        args.extend(["/N", tab])
    args.append("/SSH2")
    if opts.accept_host_keys:
        args.append("/ACCEPTHOSTKEYS")
    if opts.username:
        args.extend(["/L", opts.username])
    if opts.port != 22:
        args.extend(["/P", str(opts.port)])
    args.append(target)
    return args


def open_securecrt_ssh(
    host: str,
    *,
    options: SecureCRTLaunchOptions | None = None,
    hostname: str = "",
) -> str | None:
    """Launch SecureCRT. Returns an error message, or None on success."""
    opts = (options or SecureCRTLaunchOptions()).normalized()
    binary = resolve_securecrt_binary(opts.path)
    if binary is None or not Path(binary).is_file():
        return f"SecureCRT is not installed ({opts.path})."
    try:
        command = securecrt_ssh_command(host, opts, hostname=hostname)
    except ValueError as exc:
        return str(exc)
    try:
        subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return f"Could not open SecureCRT: {exc}"
    return None
