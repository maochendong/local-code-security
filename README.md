# Local Code Security

Local-first、模型无关、可审计的代码安全扫描器。架构借鉴
[`openai/codex-security`](https://github.com/openai/codex-security) 的核心思想：模型只负责安全判断，
宿主负责文件清点、稳定身份、覆盖率、SQLite 台账、状态推进和确定性报告。

单进程扫描主链：

- 前台阻塞 CLI，以及 `status/show/cancel`；
- OpenAI-compatible 本地模型后端，面向 DeepSeek、Qwen3 8B 等 128K Profile；
- 64K 工作上下文、16K 结构化输出预留、显式关闭 thinking；
- 固定版本 Semgrep 候选输入和模型发现/验证/攻击路径判断；
- 默认并发额度 1，但调度边界使用
  `ScanCoordinator + ConcurrencyPolicy + TaskExecutor`；
- SQLite 审计台账（含生产级 `findings` / `finding_occurrences` 投影）和不可变
  Canonical JSON、Markdown、SARIF 制品。

本地 Agent 闭环：

- JSONL Agent CLI v1 宿主栈：握手、工具派发、两阶段 `submit_phase_result`
  （durable stage → fenced promote）、取消序列与 10 个协议错误码；
- `AgentSandbox`：macOS seatbelt（probe 验证）/ Linux bwrap /
  显式 `allow_unsandboxed_agent` 开发降级；
- 7 个只读调查工具与唯一结果提交通道；
- `LocalAgentBackend`：按 `[execution]` 配置把各阶段路由到
  `model:<profile>` 或 `agent:<name>`；
- 参考 Agent `code-security-agent-jsonl`（JSON grammar 动作循环）；
- `agent_tasks`/`agent_submissions` 台账（SQLite migration v2）；
- Agentic 评测 track 与 policy gates（Fake 可验证部分）。

Deep Scan 与公共 MCP：

- `--mode deep` 在一次扫描内串行运行确定性风险 focus；Inventory、Semgrep、Threat Model
  各执行一次，发现阶段多轮运行，Validation 与 Attack Path 最后集中执行一次；
- Deep pass、预算、停止原因和领域结果全部写入带 lease fence 的 SQLite 台账；
- stdio MCP 暴露 `security_scan_start/status/wait/cancel/result/finding_get` 六个公共工具；
- MCP `start` 异步返回 `scanId`，CLI 前台阻塞；全局并发默认额度为 1，但它是可配置策略，
  不是领域约束；
- 每个 MCP session 共享一个 Coordinator，EOF/SIGTERM 会清理该 session 拥有的排队或运行任务。

离线实现与 Fake-backend conformance 已具备；真实模型资格（DeepSeek-v4-flash sealed
baseline 非劣检验）仍需要真实 endpoint、精确的模型 artifact/revision/quantization、
tokenizer 与 chat-template digest、硬件/运行时元数据、冻结评测输入、预注册 power 证据，
以及独立 canary 观测后批准的 reference bundle。
未满足这些外部条件时状态必须保持 `experimental` / `compatible` / `not_evaluable`，不能标记
`benchmark_qualified`。

## 快速开始

需要 Python 3.11–3.13、`uv`、Semgrep `1.170.0`，以及一个在本机提供
`/v1/chat/completions` 的 OpenAI-compatible 模型服务。

```bash
uv sync
cp config.example.toml local.toml
uv run code-security --config local.toml scan /absolute/path/to/repository \
  --mode standard --fail-on-severity high
```

深度扫描只需改为 `--mode deep`。它使用独立的 `[limits.deep]` 预算，达到上限时会产生真实的
`completed_partial` 结果和退出码 `2`，不会把部分覆盖伪装成完整扫描。

CLI 首先输出 `scanId`，随后阻塞至封存或显式终止。制品位于配置的
`state_dir/scans/<scanId>/generations/<generationDigest>/`：

```text
scan-manifest.json
findings.json
coverage.json
report.md
exports/results.sarif
```

跨进程查看或取消：

```bash
uv run code-security --config local.toml scans status <scanId>
uv run code-security --config local.toml scans show <scanId>
uv run code-security --config local.toml scans cancel <scanId>
```

退出码约定：`0` 表示完整完成且未触发策略，`1` 表示 Finding 达到
`--fail-on-severity`，`2` 表示扫描不完整或失败，`130` 表示用户取消。

## 公共 MCP

先在配置的 `[mcp].allowed_repository_roots` 中列出允许扫描的本地根目录，然后启动 stdio
服务器：

```bash
uv run code-security --config local.toml mcp
```

MCP 不接受调用方指定输出目录，只能扫描 allowlist 内、解析后不逃逸的真实目录；SQLite、状态目录
和其他扫描的输出均不可通过公共工具读取。`security_scan_wait` 是有界等待，调用方用 `afterSeq`
游标增量消费事件；`security_scan_result` 返回终态事务封存的制品引用。
`security_finding_get` 会同时校验 sealed `findings.json` 与终态、非 provisional 的 SQLite
Finding occurrence 投影；只有二者精确一致时才返回明确标记为不可信的 Finding 内容。

## 本地模型配置

[`config.example.toml`](config.example.toml) 包含 Qwen3 8B 与 DeepSeek 本地 Profile。
默认采用保守 Token 估算，因此资格状态必须保持 `experimental`。发布级 Profile 应改用显式
`tokenizer.json + sha256`，并在固定 32K/48K/64K 预算、三个 trial 下与相同协议的
DeepSeek-v4-flash sealed baseline 做非劣检验。只有通过该门禁才能标记
`benchmark_qualified`。

模型内容和仓库内容都按不可信数据处理。扫描器不自动下载 tokenizer，不把源码、原始 Prompt、
原始模型响应或密钥写入 SQLite；未配置 fallback 时也不会自动切换模型后端。

评测命令、sealed bundle 生命周期和当前外部门禁见
[`docs/qualification/README.md`](docs/qualification/README.md)。安装后的三个入口为
`code-security`、`code-security-agent-jsonl` 和 `code-security-eval`。

## 开发验证

```bash
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run ruff check .
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run mypy src
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest -q
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest \
  --cov=code_security --cov-branch --cov-report=term-missing
UV_CACHE_DIR=/tmp/code-security-uv-cache uv build
```

批准的设计和实施计划位于 [`docs/superpowers/`](docs/superpowers/)。
