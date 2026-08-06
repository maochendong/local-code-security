# Local Code Security M1 实现计划

- 日期：2026-08-07
- 状态：执行中
- 设计基线：[`2026-08-06-local-code-security-design.md`](../specs/2026-08-06-local-code-security-design.md)
- 目标分支：`codex/m1`

## 1. M1 完成定义

M1 只有在以下条件同时成立时完成：

1. Standard CLI、确定性状态内核、SQLite、Semgrep、StructuredModelBackend、完整 Standard Scan、Canonical JSON、Markdown、SARIF 和 Eval harness 全部实现；
2. 设计 §13.1、§13.3–§13.5、§13.7、§13.8 中适用于 M1 的自动化验收通过，确定性核心覆盖率不低于 85%；
3. 核心 7 个 vulnerable fixture 全部命中，两个 safe fixture 与 prompt-injection fixture 均为零 reportable；
4. 扩展 Scanner E2E corpus 至少包含 20 个 gold findings 并达到绝对效果门槛；
5. 至少一个精确本地 Core Profile 在 32K/48K/64K 三档、3 个 trials 下，通过与同 protocol `DeepSeek-v4-flash` sealed baseline 的非劣检验，状态为 `benchmark_qualified` 而非 provisional。

代码和普通 CI 全绿但缺少第 5 项时，只能报告 “M1 implementation complete, qualification pending”，不能把 M1 标为完成。

## 2. 已冻结的实现决策

- 运行时：CPython 3.12；项目兼容范围 `>=3.11,<3.14`；使用 `uv` 锁定环境。
- 包布局：`src/code_security`；标准库 `argparse/tomllib/sqlite3`，避免 ORM 和厂商 OpenAI SDK。
- 运行依赖：`httpx`、`jsonschema`、`tokenizers`、`rfc8785`。
- 开发依赖：`pytest`、`pytest-asyncio`、`pytest-cov`、`hypothesis`、`ruff`、`mypy`。
- Semgrep 是版本冻结的外部可执行文件。默认 required；缺失或执行失败是显式 phase failure，不能解释为零候选。显式禁用仅允许开发扫描并使 Profile/Eval 不具备发布资格。
- Scan wall-clock budget 从成功领取 lease、状态进入 running 时开始，不包含 FIFO 排队时间。
- M1 中 `--mode deep` 与 `code-security mcp` 返回稳定错误 `FEATURE_NOT_AVAILABLE`，进程退出码为 2。
- M1 只实现 `StructuredModelBackend`；JSONL Agent、LocalAgentBackend、AgentSandbox、Public MCP 和 Deep Scan 留在 M2/M3。
- Python 使用 `ast` 生成强 symbol/chunk；其他语言首期使用文件级 chunk 和 weak identity。
- 扫描时把确定性 inventory 复制到输出根之外的临时只读 snapshot，Semgrep 和模型取证均读取该 snapshot；snapshot 在扫描结束后删除，不作为正式制品保存。
- Gold 始终位于扫描 target/sandbox 之外。
- 对外 `supported/default` 的模型 Profile 必须已有匹配 protocol 的 `benchmark_qualified` bundle；否则标记为 `experimental`。

## 3. 目标工程结构

```text
pyproject.toml
.python-version
src/code_security/
├── __main__.py
├── cli.py
├── config.py
├── domain/
│   ├── models.py
│   ├── states.py
│   ├── errors.py
│   ├── budget.py
│   ├── identity.py
│   └── coverage.py
├── application/
│   ├── submission.py
│   ├── coordinator.py
│   ├── executor.py
│   └── standard_scan.py
├── adapters/
│   ├── sqlite_repository.py
│   ├── inventory.py
│   ├── chunks.py
│   ├── semgrep.py
│   ├── model.py
│   └── artifacts.py
├── contracts/
│   ├── canonical.py
│   ├── registry.py
│   └── finalizer.py
├── reports/
│   ├── markdown.py
│   └── sarif.py
├── evaluation/
│   ├── scorer.py
│   ├── bootstrap.py
│   ├── protocol.py
│   └── bundles.py
└── resources/
    ├── migrations/
    ├── schemas/
    ├── prompts/
    ├── taxonomy/
    └── semgrep/
tests/
├── unit/
├── contract/
├── integration/
├── e2e/
├── support/
└── fixtures/
    ├── repositories/
    └── gold/
eval/
├── suites/
├── packets/
└── baselines/
```

文件可以在实现中进一步拆小，但不得跨越已批准的端口边界。

## 4. 执行任务

### Task 1：工程骨架与冻结资源

- 创建 `pyproject.toml`、CLI entry point、Python 版本和 lockfile；
- 固定错误码、状态枚举、13 个 coverage surfaces、family/source/control/sink taxonomy；
- 添加 Manifest、Findings、Coverage、Threat Model、Discovery、Validation、Attack Path 与 Eval JSON Schema；
- 添加版本化 Prompt bundle 和 Semgrep rule bundle；
- 建立资源 digest/registry，禁止远程 `$ref`；
- 建立测试 support：manual clock、deterministic ID、failpoint、Fake OpenAI server、Fake Semgrep。

验收：资源可从安装包加载；Schema/Prompt/taxonomy/rules digest 稳定；配置负例被拒绝。

### Task 2：确定性领域内核

- 实现 scan/phase/terminal FSM 和退出码策略；
- 实现 ResourceBudget、单调时钟、usage unavailable 语义；
- 实现规范 POSIX 路径、digest、redaction；
- 实现 strong/weak Candidate identity、observation provenance、Finding fingerprint；
- 实现 Coverage 闭合与 PartialContractFinalizer 前置判定。

验收：纯单元测试覆盖所有允许/禁止迁移、预算 N-1/N/N+1、身份去重和 Coverage 不变量。

### Task 3：SQLite、调度与取消

- 建立幂等 migration 和 M1 全部活跃表；
- 实现每事务独立连接、WAL/NORMAL、关键事务 FULL；
- 实现 `ScanCoordinator + ConcurrencyPolicy + InProcessTaskExecutor`；
- 在单个 `BEGIN IMMEDIATE` 中完成 FIFO/per-target/global quota claim；
- 实现 lease generation fencing、heartbeat、reaper；
- 实现 queued cancel CAS、running control request、idempotency；
- 实现严格的领域事务 API，禁止任意 update。

验收：多连接/多进程竞争、stale executor、cancel、lease expiry 和唯一 terminal event 测试通过。

### Task 4：ArtifactStore 与契约封存

- 实现安全输出根、content-addressed staging、atomic write、fsync、digest 和 orphan GC；
- 实现完整/partial canonical contract 生成及 Schema/交叉引用校验；
- 实现 SQLite seal 事务作为唯一正式提交点；
- 实现只从 canonical JSON 投影的 Markdown 和 SARIF 2.1.0；
- sealed generation 设为只读，failed/cancelled/interrupted 只保留 diagnostics。

验收：cancel-vs-seal 两种顺序、各 crash failpoint、路径逃逸、符号链接替换、partial 自描述和重渲染逐字节一致。

### Task 5：Inventory、chunks 与 Semgrep

- 实现 Git-aware deterministic inventory，包含未跟踪但未忽略文件；
- 排除符号链接、二进制和超限文件并记录 disposition；
- 生成 snapshot digest、只读临时 snapshot、Python AST symbols/chunks 与通用文件 chunk；
- 实现 64K packer，保留 16K completion，不截断函数/Schema/JSON；
- 实现 Semgrep runner/parser/mapper、metadata lint 和 strong/weak mapping；
- Semgrep 失败进入显式 phase failure。

验收：inventory/chunk golden、repo 不变性、真实固定 Semgrep 规则至少一组集成测试、static-only candidate provenance。

### Task 6：StructuredModelBackend

- 支持 file/endpoint/conservative tokenizer，校验 digest 与 endpoint allowlist；
- 实现 OpenAI-compatible `/chat/completions` 异步请求；
- 实现 json_schema/json_object/grammar profile 映射与 reasoning disable capability；
- 实现输入预算、请求/Schema retry、`finish_reason=length`、响应大小和 usage 处理；
- 实现 cancellation token 关闭 HTTP 请求并丢弃迟到响应；
- 记录 model_calls digest/usage/error，不保存原始 Prompt/响应。

验收：loopback Fake Server 覆盖正常、429、500、断连、非法 JSON、length、usage 缺失、上下文超限、阻塞取消与迟到响应。

### Task 7：Standard Scan 与 CLI

- 串行实现 Preflight → Inventory → Chunks → Semgrep → Threat Model → Discovery batches → Canonicalization → Validation → Attack Path → Coverage → Seal；
- 每个 Discovery batch 使用独立无历史调用；
- reportable 必须具有 Validation 和 Attack Path，其他 Candidate 明确终结；
- 实现 `ScanSubmissionService`、ScanHandle、前台 wait、status/show/cancel；
- 实现 `--fail-on-severity` 与 0/1/2/130 优先级；
- M1 未支持命令返回 `FEATURE_NOT_AVAILABLE`。

验收：完整事件顺序、逐阶段失败矩阵、跨进程 status/cancel、global quota 1、CLI 退出码矩阵和 prompt-injection 安全测试。

### Task 8：Fixtures、Scorer 与 Eval bundle

- 建立规格列出的 10 个核心 fixture，gold 放在 target 外；
- 扩展到至少 20 个独立 gold findings；
- 实现确定性一对一匹配、micro/macro、Validation macro-F1、attack-path recall/correctness、severity accuracy；
- 实现 Scanner E2E、Core Capability、protocol ID、3-trial bundle、功效分析和 fixture-clustered 单侧 95% paired bootstrap；
- 实现 baseline compatibility、expiry/canary、provisional/not_evaluable/benchmark_qualified；
- 普通 CI 使用冻结 Fake predictions 验证整个评测链，不调用真实 reference。

验收：scorer 歧义/重复/空集测试、protocol mismatch、过期/canary、样本不足和 `-0.05` 非劣边界测试。

### Task 9：最终资格与完成审计

- 安装并记录固定 Semgrep 版本与可执行文件 digest；
- 对精确本地 Profile 运行 Scanner E2E 和 Core Capability 三档、3 trials；
- 获取 protocol 匹配且已批准的 `DeepSeek-v4-flash` sealed baseline；
- 运行功效分析和相对非劣判定；
- 审计 DB/日志/artifacts 不包含源码、Prompt、响应或密钥哨兵；
- 运行 coverage、lint、typecheck、全量测试和安装后 CLI smoke；
- 逐条映射设计验收项到测试报告、artifact verifier 和 Eval manifest。

验收：默认 Profile 为 `benchmark_qualified`，所有 M1 exit gates 有当前、直接、可复核证据。

## 5. 常用验证命令

```bash
uv sync --all-extras
uv run ruff check .
uv run mypy src
uv run pytest -q
uv run pytest --cov=code_security --cov-branch --cov-report=term-missing
uv run code-security --help
uv run code-security scan tests/fixtures/repositories/path-traversal-vulnerable/repo --mode standard --config tests/fixtures/config/fake.toml
```

开发环境使用任务专用 `UV_CACHE_DIR`，不得改写 HOME。真实模型和 reference refresh 命令只在明确提供 endpoint/凭据后运行。
