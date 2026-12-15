"""Workspace: workspace/<engagement>/{recon.db, evidence/, reports/, runs/, workspace.json}."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from .db.repo import Repo, connect
from .scope import Scope


def workspace_root() -> Path:
    return Path(os.environ.get("RECONPILOT_HOME", "workspace")).resolve()


@dataclass
class Workspace:
    path: Path

    @property
    def db_path(self) -> Path:
        return self.path / "recon.db"

    @property
    def evidence(self) -> Path:
        return self.path / "evidence"

    @property
    def reports(self) -> Path:
        return self.path / "reports"

    @property
    def runs_dir(self) -> Path:
        return self.path / "runs"

    @property
    def meta(self) -> dict:
        return json.loads((self.path / "workspace.json").read_text(encoding="utf-8"))

    def repo(self) -> Repo:
        return Repo(connect(self.db_path))

    def scope(self) -> Scope:
        return Scope.load(self.meta["scope_path"])

    @property
    def configs_dir(self) -> Path | None:
        p = self.meta.get("configs_dir")
        return Path(p) if p else None

    @classmethod
    def create(cls, scope_path: Path, configs_dir: Path | None = None) -> "Workspace":
        scope = Scope.load(scope_path)
        if scope.cfg.prompt_targets or not (scope.cfg.include.domains or scope.cfg.include.cidrs):
            raise ValueError(f"{scope_path}: chưa có domain/IP trong include (chạy `reconpilot init` để nhập)")
        ws = cls(workspace_root() / scope.cfg.engagement)
        for d in (ws.path, ws.evidence, ws.reports, ws.runs_dir):
            d.mkdir(parents=True, exist_ok=True)
        configs_dir = (configs_dir or scope_path).resolve()
        if configs_dir.is_file():
            configs_dir = configs_dir.parent
        (ws.path / "workspace.json").write_text(json.dumps({
            "engagement": scope.cfg.engagement,
            "scope_path": str(scope_path.resolve()),
            "configs_dir": str(configs_dir),
        }, indent=2), encoding="utf-8")
        ws.repo()  # tạo DB + migration
        (workspace_root() / ".current").write_text(scope.cfg.engagement, encoding="utf-8")
        return ws

    @classmethod
    def resolve(cls, path: str | Path | None = None, engagement: str | None = None) -> "Workspace":
        if path:
            p = Path(path).resolve()
        else:
            root = workspace_root()
            eng = engagement or os.environ.get("RECONPILOT_ENGAGEMENT")
            if not eng and (root / ".current").exists():
                eng = (root / ".current").read_text(encoding="utf-8").strip()
            if not eng:
                raise FileNotFoundError("Chưa có workspace. Chạy: reconpilot init --scope configs/scope.yaml")
            p = root / eng
        if not (p / "workspace.json").exists():
            raise FileNotFoundError(f"{p} không phải workspace (thiếu workspace.json). Chạy reconpilot init trước.")
        return cls(p)
