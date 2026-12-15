# Changelog

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/), phiên bản theo [SemVer](https://semver.org/lang/vi/).

## [Chưa phát hành]

### Thêm
- Scope có `prompt_targets: true`: `reconpilot init` hỏi domain và IP/CIDR lúc chạy (hoặc nhận `--domain`/`--ip`),
  ghi scope đã điền vào `workspace/<engagement>/scope.yaml`. Target ngoài `authorized_targets` của file thì bắt buộc
  khai `authorized_by` + `authorization_ref` mới.

### Đổi
- `configs/scope.scanme.yaml` không ghi cố định domain/IP nữa mà hỏi lúc `init`; hiệu lực kéo dài tới 31/12/2028.

## [0.3.0] - 2026-12-06

### Thêm
- Lệnh OpenCode `/recon <ip|domain|url> [profile]`: planner hỏi xác nhận cấp phép, tạo engagement, chạy pipeline,
  giao analyst/validator/reporter và trả về báo cáo.
- MCP tool `engagement_init`: sinh scope hẹp từ một target (domain + subdomain, IP /32, CIDR ≤ /24), có hạn giờ
  và giới hạn thận trọng; bắt buộc `authorized_by` + `authorization_ref`; ghi audit_log.
- `reconpilot mcp` chạy được khi chưa có workspace và tự theo engagement hiện hành.
- 6 skill OpenCode cho giai đoạn recon/scan trong `.opencode/skills/`: `recon-methodology`, `scope-discipline`,
  `attack-surface-triage`, `service-playbook`, `finding-validation`, `report-writing`.
- Mỗi agent được cấp quyền nạp đúng skill của vai trò mình; prompt agent chỉ dẫn khi nào nạp skill nào.
- Contract test cho skill: frontmatter hợp lệ, skill tự chứa, không nhắc tool ngoài quyền của agent, tag nuclei hợp lệ.
- Tài liệu PDF hướng dẫn cài từng bước trên Windows (`docs/ReconPilot-HuongDan-Windows.pdf`).

### Đổi
- `opencode.json` gọi `.venv/bin/reconpilot mcp`, không cần kích hoạt venv trước khi mở OpenCode.

## [0.2.0] - 2026-12-06

### Thêm
- Bộ test e2e cho lớp agent:
  - **contract**: cấu hình agent khớp đúng bảng phân quyền trong spec và tool thật của MCP server; prompt không nhắc tool ngoài quyền; OpenCode thật đọc được agent.
  - **MCP e2e**: MCP client thật qua stdio đi đủ quy trình 4 agent trên lab local, có server "bẫy" ngoài scope; kiểm tra tiêu chí nghiệm thu (0 request ngoài scope, finding có evidence, response ≤ 4 KB, giới hạn targeted scan, audit actor).
  - **LLM e2e** (opt-in): `opencode run --agent planner` điều phối thật, tự skip khi provider hết quota.
- `limits.ports` / profile `ports` nhận danh sách port tùy chỉnh (`80,443,8000-8100`).
- CI tách hai job: unit (Python 3.11–3.13) và e2e (cài scanner thật, quét lab).

### Sửa
- `opencode.json` chuyển sang định dạng OpenCode v2 (`mcp.servers`, `permissions`). Định dạng cũ khiến MCP server không được nạp.
- Phân quyền agent theo least-privilege (`* → deny` rồi allow từng tool). Trước đây rule mặc định `* → allow` cho phép mọi agent gọi mọi tool.
- Frontmatter của agent là YAML hợp lệ (description có dấu `:` giờ được đặt trong dấu nháy).

## [0.1.0] - 2026-12-06

### Thêm
- Scope Controller: include/exclude domain và CIDR, thời hạn cấp phép, mode passive/active, phát hiện CNAME bên thứ ba.
- Pipeline 10 stage, có checkpoint, `--resume`, `--stages`, timeout theo stage và kill switch (`reconpilot stop`).
- Runner: audit log, evidence có sha256, token-bucket rate limit.
- Parser cho subfinder, dnsx, naabu, nmap (XML), httpx, katana, gau, nuclei, tlsx.
- Chọn template nuclei theo công nghệ (`tech_tags.yaml`).
- Check header (HSTS, CSP, cờ cookie) và TLS (hết hạn, tự ký, sai hostname).
- Điểm tin cậy 0–100 và status confirmed/likely/unverified.
- Diff giữa hai run bất kỳ.
- Báo cáo Markdown, HTML tự chứa, JSON.
- MCP server (12 tool) và 4 agent OpenCode (planner, analyst, validator, reporter).
- Dockerfile và docker-compose với phiên bản tool cố định.
- 60 unit test: scope, parser (fixture thật), DB/diff/MCP.
