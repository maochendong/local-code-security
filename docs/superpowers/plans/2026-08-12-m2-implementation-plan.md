# Local Code Security M2 实现计划

- 日期：2026-08-12
- 状态：实现完成（Task 1–12 全部落地；全量门禁绿，覆盖率 87.57% ≥ 85%）。真实模型
  Agentic Capability 资格仍为 qualification pending（需要真实 endpoint）
- 设计基线：[`2026-08-06-local-code-security-design.md`](../specs/2026-08-06-local-code-security-design.md) §5、§14 M2、§13.2
- 目标分支：`master`（单分支交付）

## 1. M2 范围

实现本地 Agent 闭环：JSONL Agent CLI v1 协议（host 侧）、`LocalAgentBackend`、`AgentSandbox`、
内部只读调查工具与唯一 `submit_phase_result` 通道、参考 Agent `code-security-agent-jsonl`、
`agent_tasks`/`agent_submissions` 台账，以及 §13.2 协议/权限/Prompt Injection/取消测试。

真实模型 Agentic Capability 评测与 `DeepSeek-v4-flash` sealed baseline 需要真实 endpoint，
本轮与 M1 一致只能报告 "implementation complete, qualification pending"，不把 M2 标为效果合格。

## 2. 冻结决策

1. 进程接口：参数数组 spawn，禁 shell；stdin/stdout JSONL，单行上限 1 MiB；stdout 出现任何非协议行即
   `AGENT_PROTOCOL_ERROR`；stderr 限长脱敏落 `stderr.log`。
2. 协议消息用代码内类型化严格校验（dataclass + 显式 `AGENT_PROTOCOL_ERROR`），不新增契约 schema 资源；
   阶段结果仍用已冻结的 `threat-model-v1`/`candidate-set-v1`/`validation-set-v1`/`attack-path-set-v1`
   校验。线协议 `resultSchema: "candidate-set/v1"` ↔ registry `candidate-set-v1` 的映射集中在协议模块。
3. 提交两阶段：`host/.accepted-result.tmp`（O_EXCL+NOFOLLOW，0o600）→ fsync → rename
   `accepted-result.json` → 按最终字节 sha256 → fsync 目录 → durable SQLite 事务插 `staged` row →
   COMMIT 后才回 `host.tool.result(submissionId/artifactRef/sha256)`。同 task+同 canonical digest
   幂等重放返回原 submission；不同 payload 协议错误拒绝。completed 仅是确认且必须是最后一条 stdout
   event；promote 在单事务内检查 scan running + lease fence + 无先行 cancel。
4. 重试：`LocalAgentBackend.execute` 对一次逻辑 phase 调用最多 `1 + profile.max_schema_retries` 个
   agent 任务，重试新建 taskId + `parent_task_id` 关联；每个任务独立进程（`session_mode="per_task"`，
   首期不实现进程复用）。
5. Sandbox：`AgentSandbox` 抽象 + 能力探测，探测失败默认拒绝启动。macOS 用 `sandbox-exec` seatbelt
   profile（deny default；只读挂 snapshot/系统库/解释器；可写仅 `agent-work/`；network-outbound 仅
   放行模型 endpoint 的 host:port）；Linux 用 `bwrap`（fs 隔离 + `--share-net`，网络细粒度限制记为
   已知缺口）。`allow_unsandboxed_agent=true` 为开发逃生口，扫描 manifest 标安全边界降级且该扫描
   不得通过发布资格 Eval。
6. 参考 Agent 首期只做 JSON grammar 动作循环（模型输出 `{"action":"tool"|"submit", ...}`），不做
   原生 Tool Calling；每次工具结果后重算 token，守 64K 工作上下文。
7. 系统策略新增版本化资源 `resources/prompts/agent_system.md`（含设计 §5.6 规定的 untrusted-data
   语义），digest 进 scan recipe；所有源码/工具结果以
   `dataClassification="untrusted_repository_data"` envelope 传给模型。
8. 环境隔离：API key 只经最小 env 集传入子进程，不写任务文件；`host/`、SQLite、其他任务目录对
   Agent 不可见（sandbox 强制 + 目录权限辅助）。
9. 错误码：adapter 风格 `AgentBackendError` 层次，10 个码：`AGENT_START_FAILED`、
   `AGENT_HANDSHAKE_TIMEOUT`、`AGENT_PROTOCOL_ERROR`、`AGENT_TOOL_DENIED`、`AGENT_TASK_TIMEOUT`、
   `AGENT_CONTEXT_EXCEEDED`、`AGENT_RESULT_MISSING`、`AGENT_RESULT_SCHEMA_INVALID`、`AGENT_EXITED`、
   `AGENT_CANCELLED`。
10. M1 遗留断层顺手修复：`bootstrap.py` 未给 `StructuredModelBackend` 接 `execution_observer`，
    `repository.record_model_call` 在生产链路无调用方；`standard.py` 的
    `unabandoned_staged_submissions` 硬编码 0 改为真实计数。

## 3. 执行任务

### Task 1：配置

- `config.py` 新增 `AgentConfig`（command/protocol/model_profile/startup_timeout_seconds/
  task_timeout_seconds/cancel_grace_seconds/completion_exit_grace_seconds/session_mode/
  allow_unsandboxed_agent）与 `[execution]` 段（threat_model/discovery/validation/attack_path →
  `model:<name>` | `agent:<name>`，默认 `model:selected`）；照现有 `from_mapping`/`validate` 两段式。
- `_validate_app_config`：`model_profile` 必须存在、protocol 精确匹配
  `code-security-agent-jsonl/v1`、session_mode 仅 `per_task`、超时/宽限为正。
- `config.example.toml` 增加 `[agents.local]` 与 `[execution]` 示例。
- 单测：配置正例/负例。

### Task 2：SQLite migration v2

- `initialize()` 泛化为按版本链逐个 apply + 每版本 checksum；v2 新增 `agent_tasks` 与
  `agent_submissions`（字段与状态机见设计 §6）。
- repository 方法（带 lease fence，关键事务 durable）：`begin_agent_task`、
  `stage_agent_submission`（幂等重读：同 digest 返回原 row，不同抛错）、`record_agent_completion`、
  `promote_agent_submission`（单事务：scan running + fence + 无先行 cancel + digest 匹配 → 写 phase
  台账；0 行即 stale → 转 abandoned）、`abandon_agent_submissions`、
  `count_unabandoned_staged_submissions`。
- 相关表加入 terminal-immutable trigger 集合。

### Task 3：任务目录与 SubmissionStore

- `adapters/submissions.py`：任务目录
  `scan/tasks/<task_id>/{request.json,agent-work/,host/,events.jsonl,stderr.log}`（0o700、拒符号链接、
  收容校验复用 artifacts 原语）；单文件 stage；orphan GC；abandon 标记。

### Task 4：协议模块

- `adapters/agent_protocol.py`：消息 dataclass（hello/task.start/tool.call/tool.result/progress/
  task.cancel/task.completed）、严格 parse、线协议 schema 名映射、10 个错误类型。

### Task 5：AgentSandbox

- `adapters/agent_sandbox.py`：probe + argv 包裹；macOS seatbelt、Linux bwrap、unsandboxed 开发模式。

### Task 6：Host 驱动

- `adapters/agent_host.py`：spawn → 握手 → task.start → tool.call 派发 → submit 两阶段 stage →
  completed 校验 → 宽限内 EOF+exit 0 → promote 输入；取消序列 host.task.cancel→SIGTERM→kill；
  task_timeout；events.jsonl/stderr.log 记录。

### Task 7：只读内部工具

- `application/agent_tools.py`：`list_review_items / read_source_excerpt / search_source /
  get_symbol_context / get_file_summary / get_threat_model / get_existing_candidates`（只读，范围校验，
  结果限长）+ `submit_phase_result` 唯一写通道；未知/越权工具 → `AGENT_TOOL_DENIED`。

### Task 8：LocalAgentBackend 与组装

- `application/agent_backend.py`：实现 `StructuredBackend.execute`；payload schema 校验与重试；
  observer/预算桥接；usage 语义；取消映射；origin provenance。
- `bootstrap.py`：按 `[execution]` per-phase 后端选择；接 `record_model_call` 生产链路；
  `unabandoned_staged_submissions` 接真实计数。

### Task 9：参考 Agent `code-security-agent-jsonl`

- 新子包 `src/code_security/agent_jsonl/`；pyproject 加 console script；JSON grammar 动作循环；
  `resources/prompts/agent_system.md` 系统策略；e2e 冒烟。

### Task 10：Fake Agent 与 §13.2 协议测试矩阵

- `tests/support/fake_agent.py` 脚本化事件序列子进程；覆盖 §13.2 全部场景与 prompt-injection 拒绝。

### Task 11：评测扩展

- `evaluation/protocol.py` 新增 agentic mode/track；`eval-manifest-v1` schema `backend` 枚举加 agent
  标识（同步更新钉住的 contract digest）；agentic 绝对门槛 gate；Fake 预测验证评测链。

### Task 12：收尾

- README 里程碑表更新；全量门禁 ruff/mypy/pytest/覆盖率 ≥85%。

## 4. 常用验证命令

```bash
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run ruff check .
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run mypy src
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest -q
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest \
  --cov=code_security --cov-branch --cov-report=term-missing
```
