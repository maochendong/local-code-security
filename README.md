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

离线实现与 Fake-backend conformance 已具备。v0.1 的本地 corpus、gold、runner 和适配器都在
同一用户信任域内，因此只能生成 sealed diagnostic evidence：receipt 固定
`status=not_evaluable`、另列 `provisionalOutcome`，且永远不能标记
`benchmark_qualified`。未来只有持有私有 holdout、使用独立 broker/OS keystore issuer 的外部
资格系统才可解除该门禁；v0.1 尚未提供该 issuer。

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
control-coverage.json
report.md
exports/results.sarif
```

## 安全控制覆盖

漏洞覆盖与安全控制覆盖是两条独立的审计链：`coverage.json` 仍只描述既有十三个漏洞
风险面；新扫描另以 `control-coverage.json` 记录控制目录、适用性、证据和最终 disposition。
自动评估的 profiles 为 `web-api`、`browser-session`、`file-exchange`、`data-privacy`、
`transport-security` 与 `access-control`。`mobile-client`、高风险交易、职责分离/离职和
服务间不可抵赖要求在 v0.1 使用 `manual_evidence`，没有外部证据时会显示为
`not_assessed`，但不会使自动覆盖不完整。

可在 `[controls]` 中显式启用或禁用 profile；禁用操作会记录在 recipe 与制品中。自动控制
出现 `needs_follow_up` 时，扫描封存为 `completed_partial` 并以退出码 `2` 返回；它绝不等同
于通过或“未发现漏洞”。控制进度字段为 `controlsTotal`、`controlsAssessed`、
`controlsViolated` 和 `controlsFollowUp`。控制目录、提示词和 Schema 都是随 wheel 分发、
参与执行配方 digest 的受信任资源；截图来源不随软件包分发。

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
默认采用保守 Token 估算，因此资格状态必须保持 `experimental`。显式
`tokenizer.json + sha256`、固定 32K/48K/64K 预算和三个 trial 可产生可审计的本地质量诊断，
但 v0.1 没有外部 qualification issuer，任何本地 DeepSeek/Qwen 结果都不能标记
`benchmark_qualified`。

模型内容和仓库内容都按不可信数据处理。扫描器不自动下载 tokenizer，不把源码、原始 Prompt、
原始模型响应或密钥写入 SQLite；未配置 fallback 时也不会自动切换模型后端。

控制效果的 25-cell 资格矩阵与 49 个 sealed evidence bundles 只能产生诊断结果：本地、
external-JSONL、Fake 和 conformance runner 的 aggregate receipt 固定为
`status=not_evaluable`、`authorizes=false`，并用 `provisionalOutcome` 表示本地门槛结果。
`benchmark_qualified` 在 v0.1 始终因 `qualification_issuer_unavailable` 被拒绝；旧的本地
receipt 也不会被追认。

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
