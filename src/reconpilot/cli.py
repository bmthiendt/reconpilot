"""CLI ReconPilot (Typer)."""
from __future__ import annotations

import json
import os
import signal
from pathlib import Path
from typing import Optional

import typer

from .workspace import Workspace

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="ReconPilot — recon/scan pipeline có kiểm soát scope.")

WS_OPT = typer.Option(None, "--workspace", "-w", envvar="RECONPILOT_WORKSPACE", help="Đường dẫn workspace/<engagement>")
ENG_OPT = typer.Option(None, "--engagement", "-e", envvar="RECONPILOT_ENGAGEMENT", help="Tên engagement trong ./workspace")


def _ws(workspace: Optional[str], engagement: Optional[str]) -> Workspace:
    try:
        return Workspace.resolve(workspace, engagement)
    except FileNotFoundError as e:
        typer.secho(str(e), fg="red", err=True)
        raise typer.Exit(2) from None


def _latest_run(ws: Workspace) -> str:
    r = ws.repo().one("SELECT id FROM runs ORDER BY id DESC LIMIT 1")
    if not r:
        typer.secho("Chưa có run nào.", fg="red", err=True)
        raise typer.Exit(2)
    return r["id"]


@app.command()
def doctor(workspace: Optional[str] = WS_OPT, engagement: Optional[str] = ENG_OPT):
    """Kiểm tra binary, phiên bản, nuclei templates, quyền naabu, workspace, scope."""
    from .doctor import run_doctor
    try:
        ws = Workspace.resolve(workspace, engagement)
    except FileNotFoundError:
        ws = None
    raise typer.Exit(1 if run_doctor(ws) else 0)


@app.command()
def init(scope: Path = typer.Option(..., "--scope", "-s", exists=True, dir_okay=False, help="File scope.yaml"),
         domain: Optional[list[str]] = typer.Option(None, "--domain", "-d",
                                                    help="Domain cần quét (scope có prompt_targets); lặp lại hoặc dấu phẩy"),
         ip: Optional[list[str]] = typer.Option(None, "--ip", help="IP/CIDR cần quét (scope có prompt_targets)"),
         authorized_by: Optional[str] = typer.Option(None, "--authorized-by", help="Ai cấp phép (target ngoài phạm vi file)"),
         authorization_ref: Optional[str] = typer.Option(None, "--authorization-ref", help="Căn cứ cấp phép")):
    """Tạo workspace/<engagement>/ + recon.db và kiểm tra scope."""
    from pydantic import ValidationError
    try:
        if _load_yaml_file(scope).get("prompt_targets"):
            ws = _init_prompted(scope, domain, ip, authorized_by, authorization_ref)
        else:
            ws = Workspace.create(scope)
    except ValidationError as e:
        typer.secho(f"scope.yaml không hợp lệ:\n{e}", fg="red", err=True)
        raise typer.Exit(2) from None
    except ValueError as e:
        typer.secho(str(e), fg="red", err=True)
        raise typer.Exit(2) from None
    sc = ws.scope()
    a = sc.active_allowed()
    typer.secho("ReconPilot là công cụ mục đích học tập. Chỉ quét hệ thống bạn sở hữu hoặc được cấp phép bằng văn bản.",
                fg="yellow")
    typer.echo(f"Workspace: {ws.path}")
    typer.echo(f"Engagement: {sc.cfg.engagement}  cấp phép: {sc.cfg.authorized_by} ({sc.cfg.authorization_ref})")
    typer.echo(f"Include: {sc.cfg.include.domains} {sc.cfg.include.cidrs}  Exclude: {sc.cfg.exclude.domains} {sc.cfg.exclude.cidrs}")
    typer.echo(f"Active: {'cho phép' if a.allowed else 'KHÔNG — ' + a.reason}")


def _load_yaml_file(path: Path) -> dict:
    import yaml
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _init_prompted(scope: Path, domain, ip, authorized_by, authorization_ref) -> Workspace:
    """Scope có `prompt_targets: true`: hỏi domain/IP (hoặc lấy từ --domain/--ip), ghi bản đã điền vào
    workspace/<engagement>/scope.yaml rồi tạo workspace từ bản đó. Profiles/tech_tags vẫn lấy ở thư mục gốc."""
    import yaml

    from .config import ScopeConfig
    from .quickstart import fill_scope, outside_authorization, parse_domains, parse_ips, split_entries
    from .workspace import workspace_root

    data = _load_yaml_file(scope)
    cfg = ScopeConfig.model_validate(data)          # kiểm tra phần còn lại của file trước khi hỏi
    auth = cfg.authorized_targets.model_dump() if cfg.authorized_targets else {"domains": [], "cidrs": []}
    interactive = not domain and not ip
    if interactive:
        typer.echo(f"Scope {scope.name}: nhập target cho lần quét này (cách nhau bằng dấu phẩy, gõ - để bỏ trống).")
        typer.echo(f"Cấp phép của file ({cfg.authorization_ref}) chỉ phủ: {auth['domains']} {auth['cidrs']}")
    while True:
        try:
            if interactive:
                d_raw = typer.prompt("Domain", default=",".join(auth["domains"]) or "-")
                i_raw = typer.prompt("Địa chỉ IP/CIDR", default=",".join(auth["cidrs"]) or "-")
                domains = parse_domains([x for x in split_entries(d_raw) if x != "-"])
                cidrs = parse_ips([x for x in split_entries(i_raw) if x != "-"])
            else:
                domains, cidrs = parse_domains(split_entries(domain)), parse_ips(split_entries(ip))
            if not domains and not cidrs:
                raise ValueError("cần ít nhất một domain hoặc IP")
            break
        except ValueError as e:
            if not interactive:
                raise
            typer.secho(f"  {e}. Nhập lại.", fg="red")
    bad = outside_authorization(domains, cidrs, auth)
    if bad:
        typer.secho(f"Ngoài phạm vi cấp phép của file: {bad}. Cần thông tin cấp phép cho các target này.", fg="yellow")
        if interactive or not authorized_by:
            authorized_by = authorized_by or typer.prompt("Ai cấp phép (authorized_by)")
        if interactive or not authorization_ref:
            authorization_ref = authorization_ref or typer.prompt("Căn cứ cấp phép (hợp đồng/ticket/email/URL)")
    filled = fill_scope(data, domains, cidrs, authorized_by, authorization_ref)
    ScopeConfig.model_validate(filled)
    d = workspace_root() / filled["engagement"]
    d.mkdir(parents=True, exist_ok=True)
    out = d / "scope.yaml"
    header = f"# Sinh bởi `reconpilot init --scope {scope}` từ target nhập lúc init. Chạy lại init sẽ ghi đè.\n"
    out.write_text(header + yaml.safe_dump(filled, allow_unicode=True, sort_keys=False, default_flow_style=None),
                   encoding="utf-8")
    return Workspace.create(out, configs_dir=scope.resolve().parent)


@app.command()
def run(profile: str = typer.Option("standard", "--profile", "-p", help="passive | standard | deep"),
        stages: Optional[str] = typer.Option(None, "--stages", help="Chạy một số stage, ví dụ http,vulns"),
        resume: Optional[str] = typer.Option(None, "--resume", help="Tiếp tục run bị dừng"),
        run_id: Optional[str] = typer.Option(None, "--run-id", hidden=True),
        actor: str = typer.Option("cli", "--actor", hidden=True),
        workspace: Optional[str] = WS_OPT, engagement: Optional[str] = ENG_OPT):
    """Chạy pipeline."""
    from .pipeline import Pipeline, install_sigterm
    ws = _ws(workspace, engagement)
    install_sigterm()
    only = [s.strip() for s in stages.split(",")] if stages else None
    try:
        rid = Pipeline(ws, log=lambda m: print(m, flush=True), actor=actor).run(profile, only, resume, run_id)
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    typer.echo(f"\nXem: reconpilot status {rid}   |   Báo cáo: reconpilot report {rid} --format html")


@app.command()
def status(run_id: Optional[str] = typer.Argument(None), workspace: Optional[str] = WS_OPT,
           engagement: Optional[str] = ENG_OPT):
    """Trạng thái từng stage, số đếm asset/finding, host bị Scope Controller loại."""
    ws = _ws(workspace, engagement)
    repo = ws.repo()
    run_id = run_id or _latest_run(ws)
    r = repo.one("SELECT * FROM runs WHERE id=?", run_id)
    if not r:
        typer.secho(f"Không có run {run_id}", fg="red", err=True)
        raise typer.Exit(2)
    alive = (ws.runs_dir / f"{run_id}.pid").exists()
    typer.echo(f"Run {r['id']}  profile={r['profile']}  status={r['status']}{' (đang chạy)' if alive else ''}  "
               f"{r['started_at']} -> {r['finished_at'] or '…'}")
    for s in repo.q("SELECT * FROM stage_runs WHERE run_id=? AND stage!='init' ORDER BY rowid", run_id):
        typer.echo(f"  {s['stage']:<13} {s['status']:<11} {s['error'] or ''}")
    counts = {t: repo.one("SELECT COUNT(*) c FROM seen s JOIN assets a ON a.id=CAST(s.key AS INTEGER) "
                          "WHERE s.run_id=? AND s.kind='asset' AND a.type=?", run_id, t)["c"]
              for t in ("domain", "subdomain", "ip", "service", "url")}
    typer.echo("Assets: " + "  ".join(f"{k}={v}" for k, v in counts.items()))
    fs = repo.q("SELECT severity, status, COUNT(*) c FROM findings WHERE last_seen_run=? GROUP BY 1,2 "
                "ORDER BY 1", run_id)
    typer.echo("Findings: " + ("  ".join(f"{x['severity']}/{x['status']}={x['c']}" for x in fs) or "0"))
    denied = repo.q("SELECT a.type, a.value, d.reason, d.third_party FROM scope_decisions d JOIN assets a ON a.id=d.asset_id "
                    "WHERE d.run_id=? AND (d.allowed=0 OR d.third_party=1) LIMIT 50", run_id)
    if denied:
        typer.echo("Bị loại / chỉ passive:")
        for d in denied:
            typer.echo(f"  {d['type']:<9} {d['value']:<40} {d['reason']}")


@app.command()
def stop(run_id: str, workspace: Optional[str] = WS_OPT, engagement: Optional[str] = ENG_OPT):
    """Kill switch: SIGTERM cho cả process group của run."""
    ws = _ws(workspace, engagement)
    pid_file = ws.runs_dir / f"{run_id}.pid"
    if not pid_file.exists():
        typer.echo(f"Run {run_id} không chạy.")
        raise typer.Exit(1)
    pid = int(pid_file.read_text())
    try:
        if hasattr(os, "killpg"):
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        else:  # Windows: không có process group kiểu POSIX
            os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pid_file.unlink(missing_ok=True)
        typer.echo("Process đã thoát.")
        raise typer.Exit(1) from None
    typer.echo(f"Đã gửi SIGTERM tới process group của PID {pid}. Tiếp tục bằng: reconpilot run --resume {run_id}")


@app.command()
def diff(run_a: Optional[str] = typer.Argument(None), run_b: Optional[str] = typer.Argument(None),
         as_json: bool = typer.Option(False, "--json"), workspace: Optional[str] = WS_OPT,
         engagement: Optional[str] = ENG_OPT):
    """So sánh hai run (mặc định: hai run gần nhất)."""
    from .stages.diff import compute_diff
    ws = _ws(workspace, engagement)
    repo = ws.repo()
    if not (run_a and run_b):
        runs = [r["id"] for r in repo.q("SELECT id FROM runs WHERE status IN ('done','partial') ORDER BY id DESC LIMIT 2")]
        if len(runs) < 2:
            typer.echo("Cần ít nhất hai run đã xong.")
            raise typer.Exit(1)
        run_b, run_a = runs
    d = compute_diff(repo, run_a, run_b)
    if as_json:
        typer.echo(json.dumps(d, indent=2, ensure_ascii=False))
        return
    typer.echo(f"# Diff {run_a} -> {run_b}\n")
    for title, key, fmt in (
        ("Tài sản mới", "assets_new", lambda x: f"{x['type']} {x['value']}"),
        ("Tài sản biến mất", "assets_gone", lambda x: f"{x['type']} {x['value']}"),
        ("Đổi phiên bản", "version_changed", lambda x: f"{x['value']}: {x['tech']} {x['old']} -> {x['new']}"),
        ("Finding mới", "findings_new", lambda x: f"[{x['severity']}] {x['title']} @ {x['target']}"),
        ("Finding đã sửa", "findings_fixed", lambda x: f"[{x['severity']}] {x['title']} @ {x['target']}"),
    ):
        typer.echo(f"## {title} ({len(d[key])})")
        for x in d[key]:
            typer.echo(f"- {fmt(x)}")
        typer.echo("")


@app.command()
def report(run_id: Optional[str] = typer.Argument(None),
           fmt: str = typer.Option("md", "--format", "-f", help="md | html | json"),
           workspace: Optional[str] = WS_OPT, engagement: Optional[str] = ENG_OPT):
    """Xuất báo cáo Markdown / HTML (tự chứa) / JSON."""
    from .report.builder import build
    ws = _ws(workspace, engagement)
    run_id = run_id or _latest_run(ws)
    for f in fmt.split(","):
        if f not in ("md", "html", "json"):
            raise typer.BadParameter("format phải là md, html hoặc json")
        typer.echo(build(ws, run_id, f))


@app.command()
def mcp(workspace: Optional[str] = WS_OPT, engagement: Optional[str] = ENG_OPT):
    """MCP server (stdio) cho OpenCode. Không chỉ định workspace thì theo engagement hiện hành (có thể chưa có:
    agent tạo bằng engagement_init qua lệnh /recon)."""
    from .mcp_server import serve
    serve(_ws(workspace, engagement) if (workspace or engagement) else None)


@app.command(hidden=True)
def job(job_id: str, workspace: Optional[str] = WS_OPT, engagement: Optional[str] = ENG_OPT):
    """Chạy một targeted scan (do MCP tạo) — nội bộ."""
    from .targeted import run_job
    run_job(_ws(workspace, engagement), job_id)


def main():  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
