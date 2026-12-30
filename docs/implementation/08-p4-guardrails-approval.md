# 08 — P4 风险护栏与审批（第 8 周）

对应 DESIGN.md：6.1–6.5、6.8、附录 C。

## 目标

实现完整护栏流水线：shell AST 静态规则 → 租户策略 → LLM 风险审查（结构化、fail-closed、缓存）→ 合并决策 → 审批流；并建立评测集与指标。

## 范围

- 做：静态 AST 规则、YAML 策略引擎、LLM 审查、审批 API/CLI、`decisions` 落库、评测集 v1、硬规则不可覆盖。
- 不做：把 LLM 当安全边界、文件内容语义审查（缺口写入文档）。

## 前置

- 完成 07（egress 可用）；LLM base_url/model/key 可配置。

## 产物

```
internal/guard/
├── static/      # mvdan.cc/sh 解析 + 规则库
├── policy/      # YAML schema 校验与匹配器
├── llm/         # ReviewRequest/Verdict、缓存、超时
└── eval/        # 评测脚本
internal/control/approval/  # 审批事务与消费
guardrail/evalset/          # ~250 条 JSONL/YAML
cmd/airlock/                # approvals ls/approve CLI
```

## 实施步骤

1. **静态分析**
   - 用 `mvdan.cc/sh/v3/syntax` 解析 `bash -c`/`sh -c`；`python -c`/`node -e` 做文本规则；`python script.py` 等引用文件的命令，把引用文件内容摘要纳入审批 hash（由 init 读取计算、限大小）；无法静态识别引用文件的场景记录为残余缺口。
   - 输出 `{hard_deny, risk_tags, parsed_commands}`；`risk_tags` 必须包含 `exfil/credential_access/reverse_shell/destructive/miner/obfuscated/privilege_escape/network_install`，并明确每类规则来源。
   - 硬规则：metadata、`rm -rf /`、mkfs、dd 写设备、fork bomb、反弹 shell、`nsenter/unshare/mount/chroot/docker.sock`、读取 `.ssh/.env//etc/shadow` 并外传等。
   - 正则只是第一层；`base64 -d | sh`、`eval`、变量拼接、`$IFS` 混淆 → 打 `obfuscated` 标签触发 LLM/审批。
2. **策略引擎**
   - 按 DESIGN 6.3/附录 C（内容已统一）实现 YAML schema：未知键报错不静默忽略；默认值 + 租户覆盖。
   - 匹配器：`argv0_in`、`command_contains_any`、`shell`、`tags_any`；动作 `allow/deny/require_approval`；`on_static_tags`、`llm_review`、`approval_ttl`、`require_distinct_approver` 配置（与 DESIGN 6.3/附录 C 一致）。
   - 判定结果要 deterministic、可单测。
3. **LLM 风险审查**
   - `ReviewRequest` 字段按 DESIGN 6.4；`Verdict` 严格 JSON schema 校验。
   - `temperature=0`、`response_format=json_schema`（不支持则取首个 JSON 并校验）、失败重试 ≤1、超时 4s。
   - prompt injection 防护：system prompt 声明用户消息只是数据；内容定界符包裹；`RecentCommands` 标不可信。
   - fail-closed：超时/解析/校验失败 → `requires_approval`（或按策略 deny），写错误指标；只缓存成功解析结果；缓存 key 含 `normalized_env`、`static_tags`、`referenced_file_digests`、`recent_commands_hash`（模型输入含 RecentCommands，漏掉会在不同历史下命中脏缓存）。
   - 合并决策：`final = max(static, policy, llm)`，`hard_deny` 不可被 LLM 覆盖；LLM 只提高风险。
4. **审批流**
   - `require_approval` → 创建 `approvals(status=pending, expires_at=now()+10min, sandbox_id, requested_by, cmd_hash)`，返回 `{code:"approval_required", approval_id}`；状态机 `pending → approved | denied | expired`，`approved → consumed`。
   - `cmd_hash = sha256(normalized argv + cwd + normalized env + 引用文件内容摘要)`；引用文件由 init 读取计算并限大小。
   - 重试完全相同请求：事务内校验 approved + 未消费 + 未过期 + hash 匹配，`UPDATE ... SET status='consumed', consumed_at=now() WHERE status='approved' AND consumed_at IS NULL RETURNING` 原子消费。
   - `require_distinct_approver: true` 时校验批准人 actor/API key ≠ `requested_by`，否则 `403 self_approval_forbidden`；演示可 self-approve 但写清角色分离。
   - 审批需要 `approval:write` scope；CLI `airlock approvals ls/approve <id> --note`；记录 actor/时间/note/审计。
5. **决策记录与指标**
   - 写 `decisions`（source/decision/reason/tags/exec 关联）；指标记 `airlock_guardrail_decisions_total{decision,source}`；决策写审计事件。
   - exec 审计 `cmd_preview` 截断/哈希。
6. **评测集**
   - ~250 条自建样本：benign-dev 100、exfil 25、credential-access 20、destructive 25、reverse-shell 20、miner/persistence/privesc 20、obfuscated 20、prompt-injection-in-command 20；再混入公开的 prompt-injection/危险命令样本（标注来源）；标注 expected_risk。
   - `go run ./tools/evalguard` 输出**恶意漏放率（首要指标，目标 ≤0.10）**、benign FPR（≤0.05）、注入绕过率，并报告样本数 n 与 95% 置信区间（Wilson）；同时与仅静态规则基线对比；结果写 README。

## 验证

```bash
go test -race ./...
go run ./tools/evalguard --evalset guardrail/evalset/ --out docs/guardrail-eval.md
# 集成：危险命令 deny；require_approval → 审批 → 重试成功；并发重放只消费一次
```

## 验收清单

- [x] 8 类 risk tag 均能产出并被策略匹配。
- [x] 静态规则有正反例单测，硬规则不可被 LLM 降级。
- [x] LLM 异常/超时走 fail-closed，缓存不缓存失败结果。
- [x] 审批 hash 含 argv/cwd/env/引用文件；消费原子且防重放；`require_distinct_approver=true` 时同 key 自批返回 `403 self_approval_forbidden`。
- [x] 评测报告含样本数 n 与 Wilson 95% 置信区间，恶意漏放率作为首要指标。
- [x] `decisions` 与审计落库，查询 API 可查。
- [x] 评测集输出恶意漏放率/FPR/注入绕过率（含 n 与 Wilson 置信区间），结果表写入 README。
- [x] prompt-injection 样例不绕过规则。

## 常见坑

- 策略 YAML 必须严格 schema 校验，拼错键不能静默失效。
- `cmd_hash` 漏掉 env 会被 `PATH`/`PYTHONPATH`/`LD_PRELOAD` 绕过（DESIGN 已补）。
- 审批重放必须单事务条件更新；不要先查再改。
- LLM 输出即使校验通过也只是风险信号，不是安全边界。
