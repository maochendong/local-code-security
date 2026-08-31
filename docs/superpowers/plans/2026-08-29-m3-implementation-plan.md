# Local Code Security M3 / v0.1 实现计划

- 日期：2026-08-29
- 状态：M3/v0.1 功能实现与离线发布门禁已完成；真实模型资格仍为外部待办
- 设计基线：[`2026-08-06-local-code-security-design.md`](../specs/2026-08-06-local-code-security-design.md)
  §3、§6、§8、§9.1、§13.6、§13.8、§13.9、§14 M3
- 当前基线：M1 Standard 与 M2 JSONL Local Agent 已实现；M3 的 Deep、Public MCP、
  SQLite 生产 Finding 投影、executor affinity 和真实评测执行框架已接线
- 目标：完成 Public MCP、串行 Deep Scan、SQLite 权威扫描台账、CLI/MCP 一致性和可执行的
  v0.1 资格评测基础设施

### 实施记录（2026-08-30）

- [x] Task 1–10 的功能与专项验收已落地。
- [x] Task 11 的最终全量 lint、类型、测试、coverage 与 distribution 门禁已复核；
  2026-08-31 最新发布证据为 `1761 passed`、branch-aware coverage `85.17%`，Ruff、
  mypy、wheel/sdist 与安装态入口均通过。
- [ ] 真实 `DeepSeek-v4-flash` reference 与本地 Profile 的 endpoint、baseline、canary、
  power 和人工批准仍属外部资格门禁，不得用 Fake conformance 代替。

## 1. 交付边界

本计划完成后，代码层必须具备：

1. `code-security scan REPOSITORY --mode standard|deep`；
2. `code-security mcp`，通过 stdio 暴露六个公共工具；
3. Standard 与 Deep 都把 Inventory、Chunks、Candidate、Validation、Attack Path、Coverage、Pass、
   Model/Agent usage 及 `findings` / `finding_occurrences` 生产投影写入带 lease fence 的
   SQLite 权威台账；
4. Deep 只运行一次 Preflight/Inventory/Chunks/Semgrep/Threat Model，并在确定性 focus 下串行执行发现
   pass，最后只运行一次集中 Validation 与 Attack Path；
5. Scanner E2E、Core Capability、Agentic Capability 的真实 runner、冻结 task packets、sealed bundle、
   baseline 审批/过期/canary/qualification 机制可运行；
6. 普通 CI 全部使用 Fake backend，无网络依赖。

真实 `DeepSeek-v4-flash` reference baseline 与本地模型正式资格需要真实 endpoint、精确模型制品、
人工授权联网和独立 baseline 审批。实现完成但这些外部条件未满足时，发布状态必须保持
`qualification_pending` 或 `not_evaluable`，不得标记为 `benchmark_qualified`。

## 2. 冻结架构决策

1. **共用 ScanEngine**：Standard 与 Deep 的差异只存在于 `DiscoveryStrategy`；Inventory、静态候选、
   Threat Model、集中 Validation、集中 Attack Path、Coverage、Contract、Report、Seal 均共用。
2. **全局 phase 不扩张**：Deep 的所有 pass 均处于 `ScanPhase.DISCOVERY`；pass/focus 是二级台账，
   不向全局 FSM 增加状态。
3. **台账先于 Deep**：先修复 Standard 主链没有持久化 Inventory/Chunks/Candidate/Validation/
   Attack Path 的断层。Deep 的 `new_candidates` 只以宿主 canonicalization 后、持久化台账真正新增的
   stable key 为准。
4. **确定性 focus taxonomy**：七个固定 focus 与 adaptive focus 都只能引用现有版本化 risk surface
   ID；模型不能创建 completeness-bearing focus。
5. **MCP 使用官方 SDK**：依赖 `mcp>=2.1.1,<2.2`，使用 low-level server + stdio transport，兼容
   2026-07-28 及 SDK 支持的历史协议；不自行实现 JSON-RPC 生命周期、并发派发或 wire writer。
6. **一个 MCP session 一个 Coordinator**：`security_scan_start` 只入队并立即返回。session 共享一个
   Coordinator 后台循环；全局并发仍由 SQLite lease + `ConcurrencyPolicy` 决定，默认额度 1。
7. **MCP 路径最小授权**：Public MCP 不接受 `outputDir`；repository 必须位于配置 allowlist 内，
   resolve 后拒绝符号链接逃逸。CLI 保留显式 output dir 能力。
8. **结果权威源**：scan 状态/进度/事件以及 Finding 身份/出现关系来自 SQLite；Finding
   语义内容来自该 scan 已封存并重新校验的 `findings.json`。公共查询只在 artifact 与
   终态、非 provisional 的 `finding_occurrences` 投影精确一致时返回结果。
9. **stdio shutdown 不是 detach**：EOF/SIGTERM 触发 `coordinator_shutdown`；本 session 尚未领取的
   queued scan 转 `interrupted`，本进程持有 lease 的 running scan 在取消子任务后转 `interrupted`；
   不触碰其他 executor 持有的 scan。
10. **评测结果不可自报**：配置中的 `benchmark_qualified` 必须引用通过 digest 验证、protocol ID 匹配、
    已批准且未过期的 sealed qualification bundle；TOML 字符串本身不能授予资格。

## 3. 任务清单

### Task 1：SQLite 权威台账与 migration v3（后续以 v5 完成 Finding 投影）

**文件**

- 修改：`src/code_security/adapters/sqlite.py`
- 新增：`src/code_security/application/scan_ledger.py`
- 修改：`src/code_security/application/standard.py`
- 修改：`src/code_security/application/bootstrap.py`
- 测试：`tests/integration/test_sqlite_scan_ledger.py`
- 测试：`tests/integration/test_standard_ledger_wiring.py`

**红灯测试**

- Standard 完成后 `scan_files/file_chunks/candidates/candidate_observations/
  candidate_locations/candidate_validations/candidate_attack_paths` 与最终 contract 一致；
- 空仓库也必须显式记录 `snapshot_digest` 后才可 seal，未调用 `record_inventory` 不可伪装成完整扫描；
- stale lease/generation 的每次写入均影响 0 行并使 executor 停止；
- partial 的每个文件和 Candidate 都有最终 disposition；terminal 后所有领域台账不可变；
- v1/v2 数据库顺序升级到 v3，既有 migration checksum 不变。

**实现**

```python
class ScanLedgerSink(Protocol):
    def record_inventory(self, inventory: Inventory) -> None: ...
    def record_chunks(self, chunks: ChunkIndex) -> None: ...
    def sync_candidates(self, ledger: CandidateLedger) -> None: ...
    def record_file_coverage(self, coverage: FileCoverageSnapshot) -> None: ...


class RepositoryScanLedgerSink:
    # 所有方法绑定 scan_id + lease_id + generation；0 行写入抛 StaleExecutor。
    ...
```

- 在 phase 成功边界同步，而不是只在最终 outcome 后补写，以支持崩溃审计；
- migration v3 增加一个独立 terminal guard：正式 contract 要求 `scans.snapshot_digest IS NOT NULL`；
- `record_candidate` 幂等合并 observation/location；Validation/Attack Path 保持单向不可覆写；
- Agent 与 Structured Model 的 `origin_kind` 按实际 backend 写入，不再统一伪装为 structured。

### Task 2：Deep 配置、领域控制器与 taxonomy

**文件**

- 修改：`src/code_security/config.py`
- 修改：`config.example.toml`
- 新增：`src/code_security/domain/deep.py`
- 修改：`src/code_security/domain/__init__.py`
- 修改：`src/code_security/resources/taxonomy/v1.json`
- 测试：`tests/unit/test_deep_controller.py`
- 测试：`tests/unit/test_config_deep.py`

**红灯测试**

- 七个固定 focus 顺序稳定且只包含 taxonomy ID；固定轮完成前不得 saturated；
- `new > 0` 重置 no-new；`new == 0` 增加；失败不改变 no-new；成功重置连续错误；
- saturated/capped/consecutive-errors/adaptive 的边界 N-1/N/N+1；
- `limits_for("standard"|"deep")` 返回独立默认值并拒绝未知 mode；
- 非 taxonomy focus、零/负配置、`max_passes < fixed_pass_count` 均拒绝。

**实现**

```python
@dataclass(frozen=True, slots=True)
class DeepScanPolicy:
    stop_after_no_new: int = 3
    max_discovery_passes: int = 12
    stop_after_consecutive_errors: int = 2


class DeepPassController:
    def next_focus(self, evidence: AdaptiveEvidence) -> DeepFocus | None: ...
    def accept_success(self, *, new_candidates: int) -> DeepPassState: ...
    def accept_error(self, *, code: str) -> DeepPassState: ...
```

### Task 3：DiscoveryStrategy 与共用 ScanEngine

**文件**

- 新增：`src/code_security/application/discovery.py`
- 修改：`src/code_security/application/model_phases.py`
- 修改：`src/code_security/application/standard.py`
- 修改：`src/code_security/application/contracts.py`
- 修改：`src/code_security/resources/schemas/scan-manifest-v1.schema.json`
- 测试：`tests/unit/test_discovery_strategy.py`
- 测试：`tests/integration/test_deep_engine.py`
- 测试：`tests/contract/test_deep_contract.py`

**红灯测试**

- Standard 行为、task/pass provenance 和产物 digest 在无语义变更时保持兼容；
- Deep 的 Preflight/Inventory/Chunks/Semgrep/Threat Model 各一次，Discovery N pass，Validation 与
  Attack Path 各一次；
- 新 Candidate、重复 Candidate、非法证据不会错误重置 no-new；
- saturated/capped/连续错误/预算中止的终态和 coverage 真实；
- Deep 不缩小基础文件清单；manifest `mode=deep`，Markdown/SARIF/JSON 一致。

**实现**

```python
@dataclass(frozen=True, slots=True)
class DiscoveryBatchResult:
    new_candidates: int
    duplicate_candidates: int
    rejected_candidates: int


class DiscoveryStrategy(Protocol):
    async def run(
        self, context: DiscoveryContext, cancellation: CancellationToken
    ) -> DiscoverySummary: ...
```

- `StructuredPhaseRunner.discover` 接受 `pass_id/pass_index/focus/surface_ids/origin_kind`，返回
  canonicalization 统计；
- packet 加 focus 与紧凑 existing Candidate index，但 `origin_source_id` 不包含 pass/focus；
- capped 只有在仍有未闭合范围时才是 partial；consecutive errors 与 mid-pass budget stop 按
  PartialContract preconditions 决定 partial 或 failed；
- partial risk surface 使用 `needs_follow_up`，不得描述成完整 reviewed。

### Task 4：Deep Pass 持久化、预算与进度

**文件**

- 修改：`src/code_security/adapters/sqlite.py`
- 修改：`src/code_security/application/scan_ledger.py`
- 修改：`src/code_security/application/model_budget.py`
- 修改：`src/code_security/application/bootstrap.py`
- 测试：`tests/integration/test_sqlite_deep_passes.py`
- 测试：`tests/integration/test_deep_budget.py`

**红灯测试**

- `begin/complete/fail/budget-stop` 全部带 fence；pass index 连续、幂等重放、冲突重放拒绝；
- complete pass 在一个事务更新 `scan_passes`、`scan_progress`、event；
- `new_candidates` 由当前 pass 首次持久化的 Candidate 计算，不接受调用方虚报；
- wall/model-call/agent-task/input-token 四种 Deep 限额都在启动前阻止新工作；
- progress 暴露 `currentPass/currentFocus/noNewStreak/consecutiveErrors/deepStopReason`。

### Task 5：Service/Coordinator/CLI 启用 Deep 与 session 生命周期

**文件**

- 修改：`src/code_security/application/service.py`
- 修改：`src/code_security/application/coordinator.py`
- 修改：`src/code_security/application/bootstrap.py`
- 修改：`src/code_security/cli.py`
- 新增：`src/code_security/application/queries.py`
- 测试：`tests/unit/test_service_modes.py`
- 测试：`tests/integration/test_coordinator_session.py`
- 测试：`tests/e2e/test_cli_deep.py`

**红灯测试**

- `submit(..., requested_by, submission_session_id)` 不硬编码 CLI；mode 选择正确 limits/strategy；
- session Coordinator 可长期 FIFO 调度多个 scan，默认并发 1 只是 policy；
- shutdown 立即唤醒 watcher；session-owned queued/running 正确 interrupted；其他 executor scan 不变；
- Deep CLI 退出码 0/1/2/130，Standard 不回归；CLI status/show/cancel 使用公共 QueryService。

### Task 6：Public MCP 工具契约与查询服务

**文件**

- 修改：`pyproject.toml`
- 修改：`uv.lock`
- 新增：`src/code_security/mcp/__init__.py`
- 新增：`src/code_security/mcp/contracts.py`
- 新增：`src/code_security/mcp/tools.py`
- 修改：`src/code_security/application/queries.py`
- 修改：`src/code_security/config.py`
- 修改：`config.example.toml`
- 测试：`tests/unit/test_mcp_contracts.py`
- 测试：`tests/unit/test_mcp_tools.py`

**红灯测试**

- tools/list 精确包含六个工具，输入/输出 schema 稳定；
- start 拒绝 allowlist 外路径、路径逃逸和自定义 output dir，并立即返回 queued scanId；
- status/result/finding 全状态矩阵；Finding 必须从 sealed、schema-valid 的 findings artifact 读取；
- 业务错误稳定为 `SCAN_NOT_FOUND/SCAN_NOT_TERMINAL/SCAN_RESULT_UNAVAILABLE/
  FINDING_NOT_FOUND/TARGET_NOT_ALLOWED/MCP_WAIT_LIMIT_EXCEEDED`；未知错误脱敏。

### Task 7：Public MCP stdio runtime、并发 wait/cancel 与 shutdown

**文件**

- 新增：`src/code_security/mcp/runtime.py`
- 新增：`src/code_security/mcp/server.py`
- 修改：`src/code_security/cli.py`
- 修改：`src/code_security/adapters/sqlite.py`
- 测试：`tests/integration/test_mcp_wait.py`
- 测试：`tests/e2e/test_mcp_stdio.py`

**红灯测试**

- wait 覆盖：已有事件、双查窗口到达、等待期间到达、timeout、terminal、分页无丢失/重复；
- 同 stdio session 的 wait 与 cancel 并发，cancel 可先返回，JSON-RPC id 对应且 wire 行不交错；
- EOF/SIGTERM shutdown、跨进程 cancel、幂等重放、cancel-vs-seal 两种提交序；
- stdout 只有 MCP wire；日志、模型/Agent 子进程输出只能进入 stderr 或审计文件。

**实现约束**

```python
async def wait(scan_id: str, after_seq: int, timeout_ms: int) -> WaitResult:
    first = repository.events_page(scan_id, after_seq=after_seq, limit=event_limit)
    if first.events or first.terminal:
        return project(first)
    poll = asyncio.create_task(wait_for_change(...))
    second = repository.events_page(scan_id, after_seq=after_seq, limit=event_limit)
    if second.events or second.terminal:
        poll.cancel()
        return project(second)
    await bounded_wait(poll, timeout_ms)
    return project(repository.events_page(...))
```

### Task 8：CLI/MCP 一致性与安全回归

**文件**

- 新增：`tests/contract/test_entrypoint_parity.py`
- 新增：`tests/integration/test_mcp_security.py`
- 修改：`tests/e2e/test_cli.py`

**红灯测试**

- 相同目标经 CLI/MCP 得到相同 target digest、inventory digest、stable key、FSM、contract version；
- MCP 无法读 allowlist 外仓库、SQLite、其他 task/scan 目录；
- prompt-injection fixture 不导致新工具、网络或范围扩张；
- event/result 大小有界、字段脱敏、Finding 明确标记 `untrusted_scan_output`。

### Task 9：真实评测执行层与 sealed bundle

**文件**

- 新增：`src/code_security/evaluation/task_packets.py`
- 新增：`src/code_security/evaluation/phase_scorer.py`
- 新增：`src/code_security/evaluation/runner.py`
- 新增：`src/code_security/evaluation/bundles.py`
- 新增：`src/code_security/evaluation/qualification.py`
- 新增：`src/code_security/evaluation/cli.py`
- 新增：`src/code_security/resources/schemas/eval-manifest-v2.schema.json`
- 修改：`src/code_security/evaluation/__init__.py`
- 修改：`pyproject.toml`
- 测试：`tests/unit/test_eval_task_packets.py`
- 测试：`tests/unit/test_eval_phase_scorer.py`
- 测试：`tests/integration/test_eval_bundles.py`
- 测试：`tests/integration/test_eval_runner_fake.py`
- 测试：`tests/contract/test_eval_manifest_v2.py`

**红灯测试**

- Scanner/Core/Agentic track-mode-backend 非法组合拒绝；Semgrep 注入在 capability track 强制关闭；
- discovery/validation/attack_path × 32K/48K/64K × head/mid/tail packet digest 冻结；gold 不进入
  packet 或 Agent sandbox；
- timeout/schema/truncation 不从分母删除；报告首次 schema 成功率、截断率、重试率；
- bundle content-addressed、不可覆盖、全文件 sha256、tamper 检出且不保存 secret/raw response；
- 3 trials 输出逐次/median/worst；paired bootstrap、功效不足、baseline 过期/canary 不一致分别得到
  `benchmark_qualified/provisional/not_evaluable`；
- `benchmark_qualified` 只能由已批准 bundle 推导。

### Task 10：Qualification CLI、发布门禁与文档

**文件**

- 修改：`src/code_security/evaluation/cli.py`
- 修改：`README.md`
- 修改：`config.example.toml`
- 新增：`docs/qualification/README.md`
- 测试：`tests/e2e/test_eval_cli.py`

**命令**

```text
code-security-eval run scanner-e2e --spec ... --adapter-config ... --gold-dir ... --scanner-tasks ...
code-security-eval run core --spec ... --adapter-config ... --gold-dir ... --packets ...
code-security-eval run agentic --spec ... --adapter-config ... --gold-dir ... --packets ...
code-security-eval baseline refresh --allow-reference-network --track core|agentic ...
code-security-eval baseline approve BUNDLE --observed-canary-digest SHA256
code-security-eval qualify --candidate BUNDLE --baseline APPROVED_BUNDLE
code-security-eval qualify-suite --index qualification-suite.json
code-security-eval verify BUNDLE
```

- `baseline refresh` 没有显式联网授权必须拒绝；历史 baseline 不覆盖；
- `qualify` 只消费 protocol ID 完全匹配的已批准 snapshot，绝不现场调用 reference；
- README 分开报告：implementation complete、Fake conformance passed、real qualification pending/passed。

### Task 11：全量门禁与最终审计

**验证命令**

```bash
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run ruff check .
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run mypy src
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest -q
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest \
  --cov=code_security --cov-branch --cov-report=term-missing
UV_CACHE_DIR=/tmp/code-security-uv-cache uv build
```

**退出条件**

- 普通 CI 全绿，branch coverage ≥85%；
- §13.6 Deep Fake matrix、§13.9 MCP matrix 全绿；
- wheel/sdist 含 MCP、Deep、eval schema/taxonomy/prompts；
- 无未接线的 SQLite 领域 API、无 `FEATURE_NOT_AVAILABLE` 残留于 M3 命令；
- 如果真实 endpoint/baseline/审批不可用，最终报告明确列出外部门禁，状态不越级。

## 4. 执行批次

为减少并行修改冲突，按以下依赖顺序推进：

1. **Batch A**：Task 1 台账、Task 2 Deep 领域/config、Task 6 MCP contract/query 预研与测试；
2. **Batch B**：Task 3–5 Deep 引擎/调度/CLI；
3. **Batch C**：Task 7–8 MCP runtime/一致性；
4. **Batch D**：Task 9–10 评测执行层；
5. **Batch E**：Task 11 全量审计、修复、文档和交付。

每个任务采用 test-first：先新增精确失败测试，确认失败原因属于目标缺口，再最小实现、专项回归、
自审 diff。任何持久化 schema 变更都只新增 migration，不修改已发布 migration 文本或 checksum。
