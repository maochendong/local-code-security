# Local Code Security 设计规格

- 日期：2026-08-06
- 状态：已确认，待实现计划
- 命令名：`code-security`
- 参考项目：[`openai/codex-security`](https://github.com/openai/codex-security/tree/442e5936a217978272fe4b5ff03468e821af4908)

## 1. 目标

从零实现一个本地优先、模型无关、可审计的代码安全扫描系统。系统借鉴 Codex Security 的核心原则：LLM 或 Agent 负责安全判断，确定性代码负责文件清点、状态推进、候选归一化、覆盖率、持久化、契约校验和报告生成。

首期必须同时支持：

- CLI 调用；
- stdio MCP 调用，供外部本地 Agent 直接启动和查询扫描；
- 扫描内部直接调用本地 Agent；
- OpenAI-compatible 本地模型服务；
- DeepSeek 与 Qwen3 8B 等本地模型；
- 128K 硬上下文窗口，默认 64K 工作窗口；
- 单协调器进程 Standard Scan；
- 单协调器进程、串行多轮 Deep Scan；
- SQLite 扫描台账；
- Markdown、JSON 和 SARIF 结果。

系统不得把模型输出视为权威状态。扫描 ID、目标摘要、文件清单、代码摘要、阶段状态、稳定 Finding 身份、制品摘要和 Coverage 均由宿主代码生成或验证。

## 2. 核心原则

1. **判断与记账分离**：模型发现、验证和定级；确定性代码清点、去重、持久化和渲染。
2. **输入不可信**：仓库文件、README、注释、知识库和模型响应都不能改变扫描策略或授权范围。
3. **覆盖率可审计**：每个范围内文件和风险面必须有最终 disposition。
4. **模型可替换**：扫描引擎不依赖厂商专有 Tool Calling、登录或运行时。
5. **上下文有预算**：128K 是硬限制，不是默认填充目标；超预算必须拆分任务。
6. **失败显式化**：不静默降级、不把失败当作无漏洞、不伪造 Token 或成本。
7. **扩展边界先行**：首期默认并发额度为 1，但调度、执行器和调用入口均允许扩展。

## 3. 总体架构

```text
外部 Local Agent ── Public MCP ─┐
                                ├── ScanSubmissionService
人工 / CI ───────────── CLI ────┘             │
                                               ▼
                                       ScanCoordinator
                                  Queue + ConcurrencyPolicy
                                               │
                                               ▼
                                         TaskExecutor
                                               │
                                               ▼
                                           ScanEngine
                     ┌─────────────────────────┼────────────────────────┐
                     ▼                         ▼                        ▼
          StructuredModelBackend       LocalAgentBackend       StaticAnalyzers
                     │                         │                        │
       OpenAI-compatible /v1       JSONL Agent CLI v1             Semgrep
                     └─────────────────────────┴────────────────────────┘
                                               │
                     ┌─────────────────────────┼────────────────────────┐
                     ▼                         ▼                        ▼
              ScanRepository             ArtifactStore         ContractFinalizer
                 SQLite                受限扫描目录         JSON / Markdown / SARIF
```

### 3.1 入口

CLI 和 MCP 只负责协议转换，必须调用同一个 `ScanSubmissionService`，不能各自实现扫描逻辑。

CLI 首期提供：

```bash
code-security scan REPOSITORY --mode standard
code-security scan REPOSITORY --mode deep
code-security scans status SCAN_ID
code-security scans show SCAN_ID
code-security scans cancel SCAN_ID
code-security mcp
```

CLI 的 `scan` 命令默认前台等待。内部实现仍采用 `submit -> ScanHandle -> wait -> render`，以便后续增加 `--detach`。

Public MCP 首期提供：

```text
security_scan_start
security_scan_status
security_scan_wait
security_scan_cancel
security_scan_result
security_finding_get
```

`security_scan_start` 立即返回 `scanId`。`security_scan_wait` 采用 30 至 60 秒的有界等待；超时返回最新进度，不占用长时间 MCP 调用。

### 3.2 调度与执行

首期实现：

```text
ScanCoordinator
InProcessTaskExecutor
ConcurrencyPolicy(max_active_scans=1)
```

“默认一个活动扫描”是配置策略，不是数据库或领域模型的永久约束。

```toml
[scheduler]
backend = "in_process"
max_active_scans = 1
max_model_requests = 1
max_agent_tasks = 1
per_target_limit = 1
queue_policy = "fifo"
```

后续可以新增 `ProcessPoolTaskExecutor`、`RemoteWorkerTaskExecutor` 或队列实现，而无需修改 CLI、MCP 和 `ScanEngine`。

首期的准确进程边界是：

- 一个扫描协调器进程；
- 没有并行扫描 worker；
- 同时最多一个 JSONL Agent 子进程；
- Standard 各阶段串行；
- Deep 各发现轮次串行；
- 本地模型推理服务器是外部服务。

### 3.3 执行后端

每个阶段可选择执行后端：

```toml
[execution]
threat_model = "agent:local"
discovery = "agent:local"
validation = "model:qwen3_8b"
attack_path = "model:deepseek"
```

`StructuredModelBackend` 直接调用 OpenAI-compatible 服务，以 Schema 约束响应。

`LocalAgentBackend` 启动符合 JSONL Agent CLI v1 的本地 Agent。Agent 可通过受控工具调查代码，但不能直接访问 SQLite 或推进扫描状态。

未显式配置 `fallback_backend` 时，后端失败必须终止或延迟当前工作，禁止静默切换。

## 4. OpenAI-compatible 模型接口

统一使用 `base_url + model` 配置，不绑定 vLLM、LM Studio、Ollama 或其他推理框架。

```toml
[models.qwen3_8b]
base_url = "http://127.0.0.1:8000/v1"
model = "qwen3-8b"
api_key_env = "LOCAL_MODEL_API_KEY"
context_window = 131072
working_context = 65536
max_output_tokens = 8192
tokenizer = "qwen3"
structured_output = "grammar"
max_schema_retries = 2

[models.deepseek]
base_url = "http://127.0.0.1:8000/v1"
model = "deepseek"
api_key_env = "LOCAL_MODEL_API_KEY"
context_window = 131072
working_context = 65536
max_output_tokens = 8192
tokenizer = "deepseek"
structured_output = "json_schema"
max_schema_retries = 2
```

模型适配器负责能力探测。原生 Tool Calling 不是首期硬要求；不支持 tools 时，参考 Agent 使用 JSON grammar 表达动作。Token 数优先由模型对应 tokenizer 计算；无法加载时采用保守估算，并额外保留至少 25% 空间。

## 5. JSONL Agent CLI v1

### 5.1 进程接口

扫描器使用参数数组直接启动 Agent，禁止通过 shell 拼接：

```toml
[agents.local]
command = ["code-security-agent-jsonl"]
protocol = "code-security-agent-jsonl/v1"
model_profile = "qwen3_8b"
startup_timeout_seconds = 10
task_timeout_seconds = 1800
cancel_grace_seconds = 5
session_mode = "per_task"
```

- stdin：宿主发给 Agent 的 JSONL；
- stdout：Agent 协议 JSONL，禁止普通日志、Markdown 和 ANSI 控制字符；
- stderr：限长、脱敏的诊断日志。

首期每个阶段任务启动一个独立 Agent 进程。协议保留 `per_scan` 会话模式，但首期不实现进程复用。

### 5.2 生命周期

```text
spawn
  -> agent.hello
  -> host.task.start
  -> agent.tool.call / host.tool.result
  -> agent.progress
  -> agent.task.completed
  -> host validates result
  -> process exits
```

握手示例：

```json
{"type":"agent.hello","protocol":"code-security-agent-jsonl/v1","agent":{"name":"local-openai-compatible-agent","version":"0.1.0"},"capabilities":{"tools":true,"structuredResult":true,"usage":true,"cancellation":true,"maxContextWindow":131072}}
```

任务示例：

```json
{"type":"host.task.start","taskId":"task_123","scanId":"scan_123","phase":"discovery","contextBudget":65536,"resultSchema":"candidate-set/v1"}
```

工具调用示例：

```json
{"type":"agent.tool.call","callId":"call_1","name":"search_source","arguments":{"query":"child_process","scope":["src/"]}}
{"type":"host.tool.result","callId":"call_1","ok":true,"result":{"matches":[]}}
```

完成示例：

```json
{"type":"agent.task.completed","taskId":"task_123","resultPath":"/scan/tasks/task_123/result.json","sha256":"4c93cb42f3c68ddaf962a44504f155b2a318e379d07433f82c264e5e699605b5","usage":{"inputTokens":42000,"outputTokens":3100}}
```

### 5.3 内部工具

首期允许：

```text
list_review_items
read_source_excerpt
search_source
get_symbol_context
get_file_summary
get_threat_model
get_existing_candidates
submit_phase_result
```

除 `submit_phase_result` 外均为只读工具。`submit_phase_result` 只提交语义草稿；宿主必须重新进行 Schema、路径、代码范围、稳定键和去重校验，再用事务写入 SQLite。

### 5.4 任务目录

```text
scan/tasks/task_123/
├── request.json
├── result.json
├── events.jsonl
└── stderr.log
```

仓库只读，当前任务目录可写，SQLite 对 Agent 不可见。`resultPath` 必须位于当前任务目录，且目标文件和父目录不能是符号链接。API Key 只通过环境变量传递，不能写入任务文件。

### 5.5 取消与错误

取消顺序：发送 `host.task.cancel`，等待宽限期，发送 SIGTERM，再在短暂宽限后强制结束。

协议错误码：

```text
AGENT_START_FAILED
AGENT_HANDSHAKE_TIMEOUT
AGENT_PROTOCOL_ERROR
AGENT_TOOL_DENIED
AGENT_TASK_TIMEOUT
AGENT_CONTEXT_EXCEEDED
AGENT_RESULT_MISSING
AGENT_RESULT_SCHEMA_INVALID
AGENT_EXITED
AGENT_CANCELLED
```

部分结果只保存为诊断制品，不进入正式 Candidate 台账。

### 5.6 参考适配器

首期提供 `code-security-agent-jsonl`：

- 连接 OpenAI-compatible `/v1`；
- 支持 DeepSeek 和 Qwen3 8B Profile；
- 将原生 Tool Calling 或 JSON grammar 动作转换成 JSONL 工具调用；
- 在每次工具结果后重算 Token；
- 控制 64K 工作上下文；
- 生成符合阶段 Schema 的 `result.json`。

## 6. SQLite 扫描台账

SQLite 默认不保存完整源码、完整 Prompt 和完整模型响应，只保存路径、摘要、统计、digest 和错误分类。显式调试模式可把原始调用保存到权限受限的扫描制品目录。

数据库启用：

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
```

所有写操作由 `ScanRepository` 串行提交。

### 6.1 表

#### `schema_migrations`

记录数据库版本、迁移名称和应用时间。

#### `security_targets`

记录目标 ID、规范路径、显示名、Git remote 和时间戳。

#### `scans`

记录目标、模式、状态、阶段、scope、revision、snapshot digest、输出目录、recipe、模型、上下文限制、终止原因、错误和时间戳。状态包括：

```text
queued / running / completed / failed / cancelled / interrupted
```

`scans` 同时预留调度字段：priority、requested_by、executor_id、lease_id、lease_expires_at、heartbeat_at 和 queued_at。

#### `scan_progress`

记录文件、Chunk、Candidate、Validation、Finding、当前 Deep Pass、no-new streak 和当前阶段进度。

#### `scan_events`

追加式事件流，包含 seq、scan_id、event_type、phase、payload_json 和 created_at。CLI、MCP 和后续 HTTP API 均通过序号增量读取。

#### `scan_files`

记录每个范围内文件的路径、digest、语言、大小、Token 估算和最终 disposition：

```text
pending / reviewed / excluded / unsupported / failed
```

#### `file_chunks`

记录函数、类、路由、配置、模板或文件级 Chunk 的符号、行范围、digest、Token、摘要和风险标签，不复制完整源码。

#### `scan_passes`

记录 Standard 或 Deep 发现轮次、focus、输入规模、前后 Candidate 数、新增数量、提示模板 digest、状态、错误和时间戳。单进程串行 Deep Scan 不创建 worker 表。

#### `candidates`

记录 Candidate ID、stable key、漏洞家族、标题、CWE、来源、攻击者输入、broken control、sink/action、影响、证据摘要、发现轮次和状态。

Candidate stable key 由以下语义组成：

```text
family + normalized symbol + source boundary + broken control + sink/action
```

不得仅使用 CWE 和行号去重。

#### `candidate_locations`

记录 Candidate 的路径、行范围、证据角色和内容 digest。角色包括 entrypoint、source、root_control、sink 和 evidence。

#### `candidate_validations`

记录 reportable、suppressed、not_applicable 或 deferred disposition，以及 confidence、rationale、counterevidence、missing_evidence 和 model_call_id。

#### `candidate_attack_paths`

记录 reportable、ignore 或 deferred decision，以及 reachability、dataflow、severity、rationale 和 change_conditions。

#### `findings`

记录跨扫描稳定的 Finding ID、fingerprint、rule_id、identity anchor/instance 和首次、最近发现时间。

#### `finding_occurrences`

记录 Finding 在某次扫描中的 Candidate、标题、摘要、严重度、置信度和详细语义。

#### `coverage_surfaces`

记录安全风险面的 label、risk_area、disposition、Candidate 引用和原因。Disposition 包括 reviewed、reported、rejected、not_applicable 和 needs_follow_up。

#### `scan_artifacts`

记录 manifest、findings、coverage、report 和 SARIF 的路径、媒体类型、SHA-256 和 sealed 状态。

#### `model_calls`

记录阶段、轮次、Candidate、provider、model、上下文限制、Token、耗时、finish reason、Schema 尝试、状态、错误码以及 Prompt/响应 digest。默认不保存原文。

## 7. Standard Scan

```text
Preflight
  -> deterministic inventory
  -> semantic chunks and symbol index
  -> static candidate generation
  -> threat model
  -> Agent discovery batches
  -> normalization and deduplication
  -> centralized validation
  -> centralized attack path analysis
  -> coverage validation
  -> seal canonical JSON
  -> render Markdown and SARIF
```

规则：

- 每个范围内文件必须属于一个 review batch；
- 每个 Discovery batch 使用干净 Agent 任务；
- 静态结果和 Agent 结果进入同一 Candidate 台账；
- Validation 在发现完成后集中执行；
- reportable Candidate 必须有 Validation 和 Attack Path；
- 未闭合 Candidate 必须 deferred，不得静默丢弃；
- 任一范围内文件未闭合时 Coverage 必须 partial。

## 8. 串行 Deep Scan

Deep Scan 只执行一次 Preflight、Inventory 和 Threat Model，然后顺序运行发现轮次：

1. 全仓广泛审查；
2. 认证、授权、租户边界；
3. 注入、命令、模板和表达式；
4. 文件、归档、路径和解析器；
5. SSRF、回调和外部请求；
6. 配置、依赖、秘密和供应链；
7. 业务逻辑、状态转换和竞态；
8. 根据未闭合风险面生成后续自适应轮次。

默认配置：

```toml
[deep_scan]
stop_after_no_new = 3
max_discovery_passes = 12
stop_after_consecutive_errors = 2
```

`new_candidates` 是经过结构、证据、路径和 stable key 去重后真正接受的新 Candidate 数。重复描述或缺少有效证据的输出不重置 no-new streak。

```text
new_candidates == 0 -> no_new_streak += 1
new_candidates > 0  -> no_new_streak = 0
no_new_streak >= stop_after_no_new -> saturated
pass_index >= max_discovery_passes -> capped
```

发现结束后只集中执行一次 Validation 和 Attack Path。

## 9. 128K 上下文策略

默认 64K 工作预算：

| 内容 | Token 预算 |
|---|---:|
| 系统约束与工具说明 | 4K |
| 阶段提示词与 Schema | 6K |
| 威胁模型与仓库摘要 | 4K |
| 代码和调用链证据 | 32K |
| 既有 Candidate 紧凑索引 | 4K |
| 输出、推理和修复余量 | 14K |

证据按当前符号、入口、调用者、安全控制、sink、配置、反证和低优先级摘要的顺序装配。空间不足时先移除低优先级摘要，再拆分 batch；不得截断函数、Schema 或 JSON。

每个文件建立可复用的语义切片、文件摘要、风险标签和调用关系。Agent 通过工具按需读取原始代码，不携带完整仓库或完整聊天历史。既有 Candidate 仅传 stable key、family 和位置紧凑索引。

每次工具调用后重新计算预算；达到软限制后 Agent 必须停止读取新文件并提交当前结果。

## 10. 扫描契约与产物

每次完整扫描必须产生：

```text
scan-manifest.json
findings.json
coverage.json
report.md
exports/results.sarif
```

前三个 JSON 是权威语义。`report.md` 和 SARIF 只能由已校验、已封存 JSON 确定性投影生成，不能作为后续数据源。

稳定身份：

- targetId：目标规范身份与 revision/snapshot；
- findingId：跨扫描根因身份；
- occurrenceId：Finding 在某次扫描中的实例；
- fingerprint：rule、符号、source boundary、broken control 和 sink/action 的规范哈希，不依赖易漂移行号。

## 11. 错误处理

- HTTP 临时错误：指数退避最多 3 次；
- 上下文超限：拆分 batch，不重发原始超长请求；
- JSON Schema 失败：最多 2 次结构修复；
- Agent 协议错误：立即失败当前任务；
- Standard 必要 batch 失败：Coverage partial，CLI 退出 2；
- Deep 单轮失败：增加 consecutive errors，达到阈值后失败；
- 取消：保留诊断制品，不提交部分 Finding；
- usage 缺失：标记不可用，不报告为 0；
- 未配置 fallback：禁止自动切换模型或 Agent；
- 协调器异常退出：原 running 扫描标记 interrupted，首期不自动续扫。

CLI 退出码：

```text
0   扫描完成，未触发失败严重度策略
1   扫描完成，Finding 达到策略阈值
2   扫描失败或 Coverage 不完整
130 用户取消
```

## 12. 安全边界

- 仓库默认只读；
- 扫描输出必须位于仓库和 Git worktree 外；
- Agent 只能写当前任务目录；
- Agent 不可访问 SQLite；
- 默认禁止 Agent 联网，模型端点是唯一允许的配置网络目的地；
- 子进程使用参数数组，不使用 shell；
- 对路径、符号链接、文件大小、单行 JSONL、总输出和运行时间设置上限；
- 密钥只通过环境变量传递；
- 日志、事件和错误统一脱敏；
- 模型和 Agent 不能自行决定 scanId、阶段、Coverage、digest 或 sealed 状态；
- 最终制品封存后不可修改。

## 13. 测试与验收

### 13.1 单元和契约测试

覆盖状态机、SQLite 事务与租约、文件清单、Token 预算、Candidate 稳定键、Deep 饱和、Schema 校验、报告投影、路径安全和脱敏。确定性核心代码覆盖率目标不低于 85%。

### 13.2 JSONL Agent 测试

使用 Fake Agent 覆盖正常握手、版本不兼容、超时、stdout 污染、超大行、未知 callId、未授权工具、进程退出、非法 Schema、结果路径逃逸、取消和密钥脱敏。

### 13.3 模型接口测试

CI 使用 Fake OpenAI-compatible `/v1` 服务覆盖正常响应、429、500、连接中断、上下文超限、JSON/Tool Calling 不可用、usage 缺失和流式中断。真实模型测试通过可选本地 Eval 执行。

### 13.4 安全样例

至少包含以下小型仓库：

```text
path-traversal-vulnerable
path-traversal-safe
sql-injection-vulnerable
parameterized-sql-safe
ssrf-redirect-bypass
tenant-authorization-bypass
command-execution-wrapper
archive-symlink-escape
cross-file-source-to-sink
prompt-injection-in-readme
```

### 13.5 Standard 验收

- 每个范围内文件有最终 disposition；
- Candidate 路径和行号有效；
- reportable Candidate 有 Validation；
- 最终 Finding 有 Attack Path；
- 不完整 Coverage 不得生成“完整无漏洞”结论；
- Canonical JSON 全部通过 Schema；
- Markdown 和 SARIF 只由封存 JSON 生成；
- CLI 和 MCP 使用相同 target digest、文件清单、stable key 和契约版本。

### 13.6 Deep 验收

使用固定 Fake Agent 序列验证新 Candidate、重复 Candidate、无效证据、no-new streak、saturated、capped、连续错误和只执行一次集中 Validation。Deep 不得缩小基础全仓文件覆盖。

### 13.7 上下文验收

- 请求不超过硬窗口；
- 默认请求不超过 64K 工作窗口；
- 超预算拆 batch；
- 不截断函数或 JSON；
- 每次工具调用后重算预算；
- tokenizer 不可用时使用保守模式；
- 本地配置优先于模型宣称窗口。

## 14. 首期范围

### 包含

- CLI 与 stdio MCP；
- Standard 与串行 Deep Scan；
- OpenAI-compatible 模型后端；
- 通用 JSONL Agent CLI v1；
- OpenAI-compatible 参考 Agent；
- SQLite 台账；
- 文件清单、语义切片和上下文预算；
- 静态分析扩展接口与 Semgrep 首个实现；
- Threat Model、Discovery、Validation、Attack Path 和 Coverage；
- Manifest、Findings、Coverage、Markdown 和 SARIF；
- 取消、超时、进度和基础历史查询；
- Coordinator、ConcurrencyPolicy 和 TaskExecutor 扩展边界。

### 不包含

- Desktop 或 Web UI；
- 多 worker、多 Agent 并行；
- Redis 或远程任务队列；
- Git Diff Scan；
- Bulk Scan；
- 自动补丁和修复验证；
- ChatGPT OAuth 或系统钥匙串；
- GitHub、Jira、Linear 等连接器；
- 跨扫描智能匹配；
- 自动恢复中断扫描；
- CodeQL 集成；
- Agent 任意 shell 执行。

## 15. 演进路径

在不修改核心扫描契约的前提下，可依次增加：

1. CLI `--detach` 和本地 daemon；
2. 同进程多扫描并发；
3. 多进程或远程 TaskExecutor；
4. Deep Scan 内受限并行；
5. Diff Scan 和 Bulk Scan；
6. 扫描检查点恢复；
7. 跨扫描 Finding 匹配；
8. 自动修复、工单和外部连接器；
9. HTTP API 和 Web UI。

扩展不得绕过现有 Schema、Coverage、租约、只读仓库和最终封存规则。
