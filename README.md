# ReconPilot

> **⚠️ Công cụ phục vụ mục đích học tập.** ReconPilot được viết để học cách xây một pipeline recon/scan an toàn
> (kiểm soát scope, lưu evidence, chấm điểm tin cậy, báo cáo). Đây **không** phải sản phẩm thương mại và chưa được
> kiểm định để dùng trong pentest thật. Chỉ quét hệ thống bạn sở hữu hoặc được **cấp phép bằng văn bản**.
> Xem [Tuyên bố miễn trừ trách nhiệm](#tuyên-bố-miễn-trừ-trách-nhiệm).

ReconPilot là một CLI + MCP server viết bằng Python. Nó ghép các công cụ mã nguồn mở
(subfinder, dnsx, naabu, httpx, katana, nuclei, tlsx, gau, nmap) thành một pipeline recon có kiểm soát scope,
chuẩn hóa kết quả vào SQLite và xuất báo cáo có bằng chứng.

## Dùng nhanh với OpenCode

Sau khi [cài đặt](#cài-đặt) (`reconpilot doctor` báo OK), mở OpenCode ngay trong thư mục repo và gõ một lệnh:

```bash
cd reconpilot
opencode
```

```
/recon scanme.nmap.org
/recon 45.33.32.156 deep
/recon example.com passive
```

Lệnh `/recon <ip|domain|url> [passive|standard|deep]` giao việc cho agent `planner`:

1. **Hỏi bạn xác nhận cấp phép** (ai cấp phép, căn cứ). Bạn không xác nhận thì dừng, không gửi request nào.
2. Gọi `engagement_init` để tự tạo scope hẹp nhất: domain kèm subdomain của nó, hoặc đúng IP đó (CIDR tối đa /24).
   Scope có hạn 8 giờ, rps 5, tối đa top-1000 port, cấm tag nuclei `dos`/`fuzz`/`intrusive`/`brute-force`.
3. Chạy pipeline, giao @analyst đào sâu, @validator xác minh finding, @reporter xuất báo cáo HTML.
4. Trả về tóm tắt và đường dẫn báo cáo trong `workspace/<target>/reports/`.

Không cần kích hoạt venv: `opencode.json` gọi thẳng `.venv/bin/reconpilot mcp`. Cần dải IP lớn hơn, quét full port
hay nhiều target thì viết `scope.yaml` riêng và dùng CLI (`reconpilot init --scope ...`).

## Bạn học được gì từ dự án này

- **Scope là hard gate trong code:** mọi target đi qua `scope.check()` trước khi tới tool. Có giới hạn thời hạn cấp phép, exclude luôn thắng include, phát hiện CNAME bên thứ ba.
- **Pipeline deterministic, resume được:** 10 stage có checkpoint, timeout riêng và kill switch.
- **Evidence-first:** mỗi finding trỏ tới raw output có sha256 và lệnh tái hiện không phá hoại.
- **Giảm false positive:** điểm tin cậy 0–100 dựa trên kết quả chạy lại, baseline soft-404, dấu hiệu WAF/CDN và wildcard DNS.
- **So sánh giữa các lần quét:** biết tài sản mới, tài sản biến mất, phiên bản đổi, finding mới và finding đã sửa.
- **LLM điều phối an toàn:** MCP tool chỉ nhận tham số có kiểu và trả response ≤ 4 KB. Agent không được dùng shell.

## Pipeline

```
init → subdomains → dns → scope_filter → ports → http → crawl → vulns → tls_headers → validate → diff
        (passive)  (passive)              (─────────────────── active ───────────────────)
```

| Profile | Việc | Gửi traffic tới target |
|---|---|---|
| `passive` | subdomain, DNS, URL lịch sử (gau) | Không |
| `standard` | + top-1000 port, httpx, katana, nuclei (medium+), header/TLS, validate | Có |
| `deep` | + `nmap -sV`, full port, nuclei (low+), crawl sâu hơn | Có |

Chi tiết kiến trúc: [docs/architecture.md](docs/architecture.md).

## Cài đặt

Cần: Python ≥ 3.11, Go ≥ 1.22, nmap. Sau khi cài, chạy `reconpilot doctor` để kiểm tra.

### macOS (Intel / Apple Silicon)

```bash
# 1. Công cụ nền
brew install go nmap uv

# 2. Scanner (Go)
for p in projectdiscovery/subfinder/v2/cmd/subfinder projectdiscovery/dnsx/cmd/dnsx \
         projectdiscovery/naabu/v2/cmd/naabu projectdiscovery/httpx/cmd/httpx \
         projectdiscovery/katana/cmd/katana projectdiscovery/nuclei/v3/cmd/nuclei \
         projectdiscovery/tlsx/cmd/tlsx lc/gau/v2/cmd/gau; do go install github.com/$p@latest; done
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.zshrc && source ~/.zshrc
nuclei -update-templates

# 3. ReconPilot
git clone https://github.com/hillnguyen528/reconpilot.git && cd reconpilot
uv venv --python 3.12 && source .venv/bin/activate && uv pip install -e .
reconpilot doctor
```

Không chạy bằng root thì naabu dùng connect scan: chậm hơn nhưng kết quả vẫn đúng.

### Windows 10/11 (qua WSL2)

Trên Windows, tool chạy trong WSL2 (Ubuntu). Bản Windows native chưa được thử: naabu cần Npcap và trình biên dịch C để build, nên không hỗ trợ.

```powershell
# PowerShell (Run as Administrator), cài xong khởi động lại máy
wsl --install -d Ubuntu-24.04
```

Mở **Ubuntu** từ Start menu, rồi chạy:

```bash
# 1. Công cụ nền
sudo apt update && sudo apt install -y nmap libpcap-dev git curl build-essential
curl -LsSf https://astral.sh/uv/install.sh | sh
curl -LO https://go.dev/dl/go1.24.0.linux-amd64.tar.gz      # Go từ go.dev, bản apt thường quá cũ
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.24.0.linux-amd64.tar.gz
echo 'export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"' >> ~/.bashrc && source ~/.bashrc

# 2. Scanner (Go)
for p in projectdiscovery/subfinder/v2/cmd/subfinder projectdiscovery/dnsx/cmd/dnsx \
         projectdiscovery/naabu/v2/cmd/naabu projectdiscovery/httpx/cmd/httpx \
         projectdiscovery/katana/cmd/katana projectdiscovery/nuclei/v3/cmd/nuclei \
         projectdiscovery/tlsx/cmd/tlsx lc/gau/v2/cmd/gau; do go install github.com/$p@latest; done
nuclei -update-templates
sudo setcap cap_net_raw,cap_net_admin=eip "$(which naabu)"   # cho phép SYN scan không cần sudo

# 3. ReconPilot: clone vào home của WSL (chạy trên /mnt/c chậm hơn nhiều)
cd ~ && git clone https://github.com/hillnguyen528/reconpilot.git && cd reconpilot
uv venv --python 3.12 && source .venv/bin/activate && uv pip install -e .
reconpilot doctor
```

Mở report từ WSL: `explorer.exe "$(wslpath -w workspace/scanme/reports/<run_id>/report.html)"`.

### Docker (macOS hoặc Windows có Docker Desktop)

Không cần cài Go/nmap; phiên bản tool đã được cố định trong image.

```bash
git clone https://github.com/hillnguyen528/reconpilot.git && cd reconpilot
docker compose build
docker compose run --rm reconpilot init --scope configs/scope.scanme.yaml   # hỏi domain + IP
docker compose run --rm -e RECONPILOT_ENGAGEMENT=scanme reconpilot run --profile standard
```

Kết quả nằm ở `./workspace/` trên máy host.

## Quét một target: scanme.nmap.org

`scanme.nmap.org` là host Nmap Project dựng sẵn để mọi người thử quét. Họ chỉ nhờ đừng quét dồn dập, nên scope mẫu đặt `rps_per_host: 5`, top-1000 port.

**Bước 1: scope.** File có sẵn: [`configs/scope.scanme.yaml`](configs/scope.scanme.yaml). File không ghi cố định domain/IP
(`prompt_targets: true`); `init` sẽ hỏi lúc chạy.

```yaml
engagement: scanme
authorized_by: "Nmap Project (public test host)"
authorization_ref: "http://scanme.nmap.org/"
valid_from: 2026-12-01T00:00:00+07:00
valid_until: 2028-12-31T23:59:59+07:00
mode: active
prompt_targets: true                     # init hỏi domain + IP
authorized_targets: { domains: ["scanme.nmap.org"], cidrs: ["45.33.32.156/32"] }   # phạm vi Nmap Project cho phép
include: { domains: [], cidrs: [] }      # để trống, điền lúc init
limits:  { rps_per_host: 5, max_concurrency: 10, ports: top-1000 }
```

**Bước 2: init + doctor**

```bash
reconpilot init --scope configs/scope.scanme.yaml   # hỏi domain, IP; tạo workspace/scanme/recon.db
reconpilot doctor                                   # kiểm tra tool, templates, scope
```

```text
Domain [scanme.nmap.org]:
Địa chỉ IP/CIDR [45.33.32.156/32]:
```

- Enter để nhận gợi ý; nhiều giá trị cách nhau bằng dấu phẩy; gõ `-` để bỏ trống một ô (phải còn ít nhất một target).
- IP nhận địa chỉ đơn hoặc CIDR tối đa `/24`; domain nhận cả `*.domain` cho subdomain.
- Không muốn hỏi (script, CI): `reconpilot init -s configs/scope.scanme.yaml --domain scanme.nmap.org --ip 45.33.32.156`.
- Cấp phép của Nmap Project chỉ phủ `authorized_targets`. Nhập target khác thì `init` bắt khai thêm người cấp phép
  và căn cứ (`--authorized-by`, `--authorization-ref`, hoặc nhập khi được hỏi). Chỉ quét hệ thống bạn sở hữu
  hoặc được cấp phép bằng văn bản.
- Scope đã điền được ghi vào `workspace/scanme/scope.yaml`; các lệnh `run`, `status`, `report` dùng bản này.
  Muốn đổi target thì chạy lại `init` (ghi đè bản cũ; dữ liệu các run trước vẫn ở `recon.db`).

**Bước 3: chạy**

```bash
reconpilot run --profile passive     # tùy chọn: chỉ DNS + nguồn công khai, không gửi traffic tới target
reconpilot run --profile standard    # đầy đủ: ports -> http -> crawl -> nuclei -> header/TLS -> validate -> diff
```

```text
[run r20261206-183437] engagement=scanme profile=standard active=yes rps=5 ports=top-1000
  ✓ subdomains    roots=1 note=không có *.domain trong scope, bỏ qua subfinder
  ✓ dns           source=dnsx resolved=1 ips=2 wildcard_hosts=0
  ✓ scope_filter  hosts_in_scope=1 third_party=0 hosts_denied=0 ips_in_scope=2
  ✓ ports         source=naabu open_ports=4 nmap_sv=0
  ✓ http          probed=4 web_endpoints=1 tech=2 soft404_baselines=1
  ...
```

**Bước 4: xem kết quả**

```bash
reconpilot status                      # trạng thái từng stage, số asset/finding, host bị loại
reconpilot report --format md,html,json
open workspace/scanme/reports/<run_id>/report.html
```

Muốn lấy phiên bản service (nmap `-sV`): `reconpilot run --profile deep` (scope vẫn giới hạn ở top-1000).

## Lệnh khác

| Lệnh | Việc |
|---|---|
| `reconpilot run --stages http,vulns` | chạy lại một số stage |
| `reconpilot run --resume <run_id>` | tiếp tục run bị dừng (bỏ qua stage đã xong) |
| `reconpilot stop <run_id>` | kill switch: SIGTERM cho cả process group |
| `reconpilot diff [run_a run_b]` | asset/finding mới, mất, đổi phiên bản |
| `reconpilot mcp --workspace workspace/scanme` | MCP server stdio cho OpenCode |

Dữ liệu nằm ở `workspace/<engagement>/`: `recon.db`, `evidence/<run>/<stage>/*.jsonl`, `reports/<run>/`.

## Chế độ agent (OpenCode, tùy chọn)

Cần OpenCode ≥ 2.x. `opencode.json` khai báo MCP server `reconpilot` (lệnh `.venv/bin/reconpilot mcp`). Server theo
engagement hiện hành (lần `init` hoặc `/recon` gần nhất); chưa có engagement thì agent tạo bằng `engagement_init`.

```bash
opencode auth login         # một lần: chọn nhà cung cấp model
opencode                    # mở trong thư mục reconpilot/
```

Cách nhanh nhất là lệnh `/recon <target>` (xem [Dùng nhanh](#dùng-nhanh-với-opencode)). Với engagement đã `init` sẵn,
chọn agent `planner` rồi giao việc, ví dụ: *"Chạy profile standard, xác minh finding từ medium trở lên, xuất báo cáo HTML."*

| Agent | Vai trò | Tool MCP được phép |
|---|---|---|
| `planner` (primary) | Xác nhận cấp phép, tạo engagement, chạy pipeline, giao việc | `engagement_init` `scope_show` `run_start` `run_status` `diff`, hỏi người dùng, gọi 3 subagent dưới |
| `analyst` | Chọn asset đáng đào sâu, targeted scan | `scope_show` `assets_query` `asset_detail` `targeted_scan` `job_status` |
| `validator` | Xác minh finding, đặt status | `findings_query` `evidence_get` `validate_finding` `finding_update` |
| `reporter` | Tóm tắt điều hành, xuất báo cáo | `findings_query` `diff` `report_build` |

Quyền theo nguyên tắc **least-privilege**: mỗi agent mở đầu bằng rule `* → deny` rồi chỉ allow đúng tool của mình
(OpenCode áp dụng rule khớp sau cùng). Không agent nào có shell, webfetch, đọc hay sửa file. Mọi truy cập mạng
đều phải qua MCP tool có tham số kiểu cố định.

`opencode.json` còn chặn `reconpilot_*`, `execute` (code mode) và `subagent` ở tầng gốc, nên các agent có sẵn của
OpenCode (`build`, `plan`, `general`...) không gọi được tool mạng nào. Agent mặc định khi mở OpenCode trong repo là
`planner`.

### Skill cho giai đoạn recon/scan

`.opencode/skills/` chứa 6 skill (định dạng chuẩn `SKILL.md`) mà OpenCode tự nạp. Mỗi agent chỉ được phép nạp
skill của vai trò mình (`{ action: skill, resource: <tên>, effect: allow }`):

| Skill | Agent | Nội dung |
|---|---|---|
| `recon-methodology` | planner | Thứ tự giai đoạn, chọn profile, đọc `run_status`, xử lý run partial/stopped, điều kiện dừng |
| `scope-discipline` | planner, analyst | Include/exclude, wildcard, CNAME bên thứ ba (CDN/PaaS), cửa sổ thời gian, xử lý khi bị từ chối |
| `attack-surface-triage` | analyst | Rubric chấm điểm asset, chọn `nmap_sv`/`nuclei_tags`/`screenshot` trong ngân sách 3 lượt, map công nghệ → tag nuclei |
| `service-playbook` | analyst | Bảng port → dịch vụ → rủi ro → bước kế tiếp được phép; cách đọc version (backport) |
| `finding-validation` | validator | Thang confidence, checklist đọc evidence, mẫu false positive theo loại, mẫu ghi chú |
| `report-writing` | reporter | Khung executive summary tiếng Việt, ngôn ngữ rủi ro, khuyến nghị khắc phục mẫu, phần giới hạn |

Skill chỉ là hướng dẫn, không mở thêm quyền: agent vẫn chỉ gọi được MCP tool của mình. Contract test kiểm tra
mỗi skill không nhắc tool mà agent dùng nó không có quyền, và tag nuclei gợi ý không thuộc nhóm bị cấm.

## Lỗi thường gặp

| Triệu chứng | Cách xử lý |
|---|---|
| `doctor` báo thiếu tool | Chạy đúng lệnh `go install` nó in ra; nhớ thêm `~/go/bin` vào PATH |
| naabu chậm / `permission denied` | Không root thì naabu dùng connect scan. Linux: `sudo setcap cap_net_raw,cap_net_admin=eip $(which naabu)` |
| Stage báo `SKIP (ScopeError: empty target list)` | Mọi host bị lọc. `reconpilot status` để xem host nào bị loại, vì sao |
| Stage active bị `SKIP (active bị từ chối)` | `mode: passive` hoặc hết `valid_until` trong scope.yaml |

## Phát triển và kiểm thử

```bash
uv pip install -e '.[dev]'
ruff check src tests
pytest -q -m "not e2e"          # nhanh, không cần mạng hay scanner
```

Bộ test có 3 tầng:

| Tầng | Lệnh | Kiểm tra |
|---|---|---|
| Unit + contract | `pytest -m "not e2e"` | Scope (44 case), parser (fixture thật), DB/diff/scoring/MCP; cấu hình agent và skill khớp MCP server, đúng least-privilege |
| E2E qua MCP | `pytest -m "e2e and not llm"` | MCP client thật qua stdio, đi đủ quy trình planner → analyst → validator → reporter trên **lab local** (`127.0.0.1`, có lỗ hổng biết trước + server "bẫy" ngoài scope). Cần scanner đã cài; mất khoảng 3 phút |
| E2E với LLM | `RECONPILOT_E2E_LLM=1 RECONPILOT_E2E_MODEL=<provider/model> pytest -m llm` | `opencode run --agent planner` tự điều phối engagement; kiểm tra bằng tác dụng thật (run, báo cáo, 0 request ra ngoài scope). Tốn quota model |

Test e2e chỉ quét lab trên máy của bạn, không gửi traffic ra Internet. Nếu thiếu tool hoặc provider hết quota, test sẽ tự skip.

Cấu trúc thư mục:

```
src/reconpilot/
├── cli.py            # lệnh Typer
├── scope.py          # Scope Controller
├── runner.py         # chạy tool: scope, audit, evidence, rate limit, timeout
├── pipeline.py       # thứ tự stage, checkpoint, resume
├── stages/           # subdomains dns scope_filter ports http crawl vulns tls_headers validate diff
├── parsers/          # output tool -> dict chuẩn hóa
├── db/               # migration SQL + repo
├── scoring.py        # điểm tin cậy
├── report/           # Jinja2 -> md / html / json
└── mcp_server.py     # MCP tools cho OpenCode
```

## Giới hạn đã biết

- Native Windows chưa được hỗ trợ, hãy dùng WSL2 hoặc Docker.
- naabu chỉ quét port trên IPv4.
- Chưa có lab benchmark tự động (`benchmark/`) để đo recall/precision.
- Test e2e với LLM thật phụ thuộc chất lượng model: model nhỏ có thể không gọi đủ tool, cần chạy lại hoặc đổi model.

## Đóng góp

Mọi đóng góp (issue, PR, tài liệu, bản dịch) đều được hoan nghênh. Đọc [CONTRIBUTING.md](CONTRIBUTING.md) và
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) trước khi gửi PR. Lỗ hổng bảo mật của chính ReconPilot: xem [SECURITY.md](SECURITY.md).

## Tuyên bố miễn trừ trách nhiệm

ReconPilot được phát hành **chỉ cho mục đích học tập và nghiên cứu**: tìm hiểu quy trình recon, cách vận hành
công cụ bảo mật mã nguồn mở và cách thiết kế hệ thống quét có kiểm soát.

- Quét, dò port hay kiểm tra lỗ hổng trên hệ thống không thuộc quyền sở hữu của bạn mà **không có giấy phép bằng văn bản**
  có thể vi phạm pháp luật (ví dụ Luật An ninh mạng 2018 và Bộ luật Hình sự Việt Nam, cùng luật tương ứng ở các nước khác).
- Để thực hành, hãy dùng lab của riêng bạn (OWASP Juice Shop, DVWA, Vulhub...) hoặc host công khai cho phép quét như
  `scanme.nmap.org`, và tôn trọng giới hạn của họ: quét nhẹ, không quét dồn dập.
- Tác giả và người đóng góp **không chịu trách nhiệm** về bất kỳ việc sử dụng sai mục đích hay thiệt hại nào do công cụ gây ra.
  Phần mềm được cung cấp "nguyên trạng" (AS IS), không kèm bảo đảm, theo [giấy phép MIT](LICENSE).

## Giấy phép

[MIT](LICENSE). Các công cụ bên thứ ba (ProjectDiscovery, gau, Nmap) có giấy phép riêng. Lưu ý giấy phép
Nmap (NPSL) có điều kiện riêng khi phân phối lại kèm sản phẩm.

