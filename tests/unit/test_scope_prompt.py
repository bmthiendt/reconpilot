"""configs/scope.scanme.yaml có `prompt_targets: true`: domain/IP nhập lúc `reconpilot init`."""
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from reconpilot.cli import app
from reconpilot.quickstart import TargetError, fill_scope, outside_authorization, parse_domains, parse_ips
from reconpilot.workspace import Workspace

ROOT = Path(__file__).resolve().parents[2]
SCANME = ROOT / "configs" / "scope.scanme.yaml"
AUTH = {"domains": ["scanme.nmap.org"], "cidrs": ["45.33.32.156/32"]}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONPILOT_HOME", str(tmp_path / "ws"))
    return tmp_path / "ws"


def test_scanme_file_asks_for_targets():
    d = yaml.safe_load(SCANME.read_text(encoding="utf-8"))
    assert d["prompt_targets"] is True
    assert d["include"] == {"domains": [], "cidrs": []}
    assert d["authorized_targets"] == AUTH
    assert d["valid_until"].isoformat() == "2028-12-31T23:59:59+07:00"


def test_parse_entries():
    assert parse_domains(["Scanme.Nmap.org.", "*.lab.test", "scanme.nmap.org"]) == ["scanme.nmap.org", "*.lab.test"]
    assert parse_ips(["45.33.32.156", "192.168.1.0/24"]) == ["45.33.32.156/32", "192.168.1.0/24"]
    for bad, fn in [("45.33.32.156", parse_domains), ("scanme.nmap.org", parse_ips), ("10.0.0.0/8", parse_ips)]:
        with pytest.raises(TargetError):
            fn([bad])


def test_outside_authorization():
    assert outside_authorization(["scanme.nmap.org"], ["45.33.32.156/32"], AUTH) == []
    assert outside_authorization(["*.scanme.nmap.org", "x.scanme.nmap.org"], ["45.33.32.0/24"], AUTH) == \
        ["*.scanme.nmap.org", "x.scanme.nmap.org", "45.33.32.0/24"]


def test_fill_scope_requires_new_authorization_outside_file():
    data = yaml.safe_load(SCANME.read_text(encoding="utf-8"))
    out = fill_scope(data, ["scanme.nmap.org"], [])
    assert "prompt_targets" not in out and "authorized_targets" not in out
    assert out["authorized_by"].startswith("Nmap Project")
    with pytest.raises(TargetError):
        fill_scope(data, ["example.com"], [])
    with pytest.raises(TargetError):
        fill_scope(data, [], [])
    out = fill_scope(data, ["lab.test"], [], "Chủ lab", "email-01")
    assert (out["authorized_by"], out["authorization_ref"]) == ("Chủ lab", "email-01")


def test_workspace_refuses_unfilled_scope(home):
    with pytest.raises(ValueError):
        Workspace.create(SCANME)


def test_init_interactive_defaults(home):
    r = CliRunner().invoke(app, ["init", "--scope", str(SCANME)], input="\n\n")
    assert r.exit_code == 0, r.output
    sc = Workspace.resolve().scope()
    assert sc.cfg.include.domains == ["scanme.nmap.org"] and sc.cfg.include.cidrs == ["45.33.32.156/32"]
    assert Workspace.resolve().configs_dir == SCANME.parent
    assert sc.check("scanme.nmap.org").allowed and not sc.check("nmap.org").allowed


def test_init_reprompts_bad_input(home):
    r = CliRunner().invoke(app, ["init", "-s", str(SCANME)], input="bad..host\n-\n-\n-\nscanme.nmap.org\n-\n")
    assert r.exit_code == 0, r.output
    assert "Nhập lại" in r.output
    cfg = Workspace.resolve().scope().cfg
    assert cfg.include.domains == ["scanme.nmap.org"] and cfg.include.cidrs == []


def test_init_flags_outside_authorization(home):
    r = CliRunner().invoke(app, ["init", "-s", str(SCANME), "-d", "lab.test", "--ip", "192.168.1.10"], input="")
    assert r.exit_code != 0
    r = CliRunner().invoke(app, ["init", "-s", str(SCANME), "-d", "lab.test", "--ip", "192.168.1.10",
                                 "--authorized-by", "Chủ lab", "--authorization-ref", "email-01"])
    assert r.exit_code == 0, r.output
    cfg = Workspace.resolve().scope().cfg
    assert cfg.authorized_by == "Chủ lab" and cfg.include.cidrs == ["192.168.1.10/32"]
