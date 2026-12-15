"""Model cấu hình: scope.yaml, profiles.yaml, tech_tags.yaml."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

PORT_ORDER = {"none": 0, "top-100": 1, "top-1000": 2, "full": 3}
PORT_LIMIT = {"none": 0, "top-100": 100, "top-1000": 1000, "full": 65535}
PORT_LIST_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


def port_count(spec: str) -> int:
    """Số port của một danh sách tùy chỉnh `80,443,8000-8100`."""
    n = 0
    for part in spec.split(","):
        a, _, b = part.partition("-")
        n += (int(b) - int(a) + 1) if b else 1
    return n


def check_ports(v: str) -> str:
    v = v.replace(" ", "")
    if v in PORT_ORDER:
        return v
    if not PORT_LIST_RE.match(v):
        raise ValueError("ports phải là none | top-100 | top-1000 | full | danh sách như 80,443,8000-8100")
    for part in v.split(","):
        a, _, b = part.partition("-")
        if not (1 <= int(a) <= 65535) or (b and not (int(a) <= int(b) <= 65535)):
            raise ValueError(f"port không hợp lệ: {part}")
    return v


SEVERITIES = ["info", "low", "medium", "high", "critical"]


class Targets(BaseModel):
    domains: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)

    @field_validator("cidrs")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        for c in v:
            ipaddress.ip_network(c, strict=False)
        return v


class Limits(BaseModel):
    rps_per_host: int = Field(10, ge=1, le=1000)
    max_concurrency: int = Field(25, ge=1, le=500)
    ports: str = "top-1000"   # none | top-100 | top-1000 | full | "80,443,8000-8100"
    nuclei_severity: list[str] = Field(default_factory=lambda: ["low", "medium", "high", "critical"])
    nuclei_exclude_tags: list[str] = Field(default_factory=lambda: ["dos", "fuzz", "intrusive", "brute-force"])

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: str) -> str:
        return check_ports(v)


class ScopeConfig(BaseModel):
    engagement: str = Field(pattern=r"^[A-Za-z0-9._-]+$")
    authorized_by: str
    authorization_ref: str
    valid_from: datetime
    valid_until: datetime
    mode: Literal["passive", "active"] = "passive"
    include: Targets
    exclude: Targets = Field(default_factory=Targets)
    limits: Limits = Field(default_factory=Limits)
    # true: include để trống trong file, `reconpilot init` hỏi domain/IP rồi ghi scope đã điền vào workspace
    prompt_targets: bool = False
    # Phạm vi mà authorization_ref thực sự cho phép (dùng làm gợi ý khi hỏi). Target nhập ngoài phạm vi này
    # thì init bắt nhập lại authorized_by / authorization_ref.
    authorized_targets: Targets | None = None

    @field_validator("valid_from", "valid_until")
    @classmethod
    def _tz(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("valid_from/valid_until phải có timezone, ví dụ 2026-12-06T08:00:00+07:00")
        return v


def load_scope_file(path: Path) -> tuple[ScopeConfig, str]:
    raw = Path(path).read_bytes()
    data = yaml.safe_load(raw) or {}
    return ScopeConfig.model_validate(data), hashlib.sha256(raw).hexdigest()


class Profile(BaseModel):
    name: str = ""
    stages: list[str]
    ports: str = "top-1000"
    nmap_sv: bool = False
    nuclei_severity: list[str] = Field(default_factory=lambda: ["medium", "high", "critical"])
    rps: int = 10
    naabu_rate: int = 300
    katana_depth: int = 2
    stage_timeouts: dict[str, int] = Field(default_factory=dict)

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: str) -> str:
        return check_ports(v)


def _load_yaml(name: str, configs_dir: Path | None) -> dict:
    if configs_dir and (configs_dir / name).exists():
        return yaml.safe_load((configs_dir / name).read_text(encoding="utf-8")) or {}
    return yaml.safe_load(resources.files("reconpilot.defaults").joinpath(name).read_text(encoding="utf-8")) or {}


def load_profiles(configs_dir: Path | None = None) -> dict[str, Profile]:
    data = _load_yaml("profiles.yaml", configs_dir)
    return {k: Profile(name=k, **v) for k, v in data.items()}


def load_tech_tags(configs_dir: Path | None = None) -> dict:
    return _load_yaml("tech_tags.yaml", configs_dir)
