from pathlib import Path

from traceplotter.securecrt import (
    SecureCRTLaunchOptions,
    is_securecrt_host,
    open_securecrt_ssh,
    resolve_securecrt_binary,
    securecrt_ssh_command,
    session_tab_name,
)


def test_securecrt_host_accepts_ipv4_and_names() -> None:
    assert is_securecrt_host("192.0.2.10")
    assert is_securecrt_host("edge.example")
    assert not is_securecrt_host("*")
    assert not is_securecrt_host("")
    assert not is_securecrt_host("not a host")


def test_session_tab_name_modes() -> None:
    assert session_tab_name("10.0.0.1", hostname="edge", mode="host") == "10.0.0.1"
    assert session_tab_name("10.0.0.1", hostname="edge", mode="hostname") == "edge"
    assert session_tab_name("10.0.0.1", hostname="edge", mode="both") == "10.0.0.1 (edge)"
    assert session_tab_name("10.0.0.1", hostname="", mode="hostname") == "10.0.0.1"


def test_securecrt_ssh_command_uses_launch_options(tmp_path: Path) -> None:
    binary = tmp_path / "SecureCRT"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)
    options = SecureCRTLaunchOptions(
        path=str(binary),
        new_tab=True,
        username="admin",
        port=2222,
        tab_name_mode="both",
        accept_host_keys=True,
    )
    assert securecrt_ssh_command(
        "203.0.113.5",
        options,
        hostname="lab-fw",
    ) == [
        str(binary),
        "/T",
        "/N",
        "203.0.113.5 (lab-fw)",
        "/SSH2",
        "/ACCEPTHOSTKEYS",
        "/L",
        "admin",
        "/P",
        "2222",
        "203.0.113.5",
    ]


def test_resolve_securecrt_app_bundle(tmp_path: Path) -> None:
    app = tmp_path / "SecureCRT.app"
    binary = app / "Contents" / "MacOS" / "SecureCRT"
    binary.parent.mkdir(parents=True)
    binary.write_text("x", encoding="utf-8")
    assert resolve_securecrt_binary(app) == binary


def test_open_securecrt_reports_missing_app(tmp_path: Path) -> None:
    message = open_securecrt_ssh(
        "192.0.2.1",
        options=SecureCRTLaunchOptions(path=str(tmp_path / "missing.app")),
    )
    assert message is not None
    assert "not installed" in message
