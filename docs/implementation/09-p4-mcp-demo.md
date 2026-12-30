# 09 — P4 MCP 与 Demo Agent（第 9 周）

对应 DESIGN.md：6.7、6.8（prompt injection 演示）、12.1。

## 目标

把沙箱平台接入 Agent 生态：MCP server 暴露全部沙箱工具，Go Demo Agent 完成端到端数据分析，并跑通三个演示脚本（数据分析、注入阻断、审批流）；Fork 并行演示在本步交付脚本桩，于步骤 10 完成真实运行与录制。

## 范围

- 做：`airlock-mcp` 全部工具、Demo Agent、演示脚本、README 初稿与 GIF/录屏。
- 不做：新平台能力；Fork 演示在步骤 10 完成后补录最终版。

## 前置

- 完成 08；平台 API、WS exec、护栏/审批可用。

## 产物

```
cmd/airlock-mcp/       # stdio/SSE MCP server
examples/agent/        # OpenAI 兼容 Demo Agent
scripts/demo/          # 3 个演示脚本 + Fork 演示桩 + 示例数据
README.md              # 初稿：一句话、架构、demo、quickstart 占位
docs/demo.gif          # 或视频链接
```

## 实施步骤

1. **MCP server**
   - 用 `mark3labs/mcp-go` 或官方 Go SDK；工具：`sandbox_create`、`sandbox_exec`、`sandbox_write_file`、`sandbox_read_file`、`sandbox_list_files`、`sandbox_snapshot`、`sandbox_fork`、`sandbox_destroy`。
   - 内部调 REST/WS；`approval_required` 返回结构化错误让 Agent/用户去审批。**MCP 不暴露审批（approve/decide）工具**：审批必须由持 `approval:write` scope 的用户/管理员走 CLI/API。
   - 配置：`AIRLOCK_URL`、`AIRLOCK_API_KEY`；stdout 日志不能污染 stdio 协议通道。
2. **Demo Agent**
   - OpenAI 兼容 Chat Completions + tool calling 循环；工具为 REST/WS 薄封装；system prompt 要求用沙箱执行。
   - 不依赖特定厂商，`base_url/model/key` 全部 env 配置。
   - Agent 应用层对工具输出/文件内容做二次确认或过滤（沙箱拦不住被 prompt injection 影响后发起的“白名单内”合法请求），并把该残余风险写进 threat-model。
3. **演示脚本**
   - 数据分析：上传 CSV → Agent 写 Python 分析/画图 → 下载 PNG。
   - Prompt 注入阻断：workspace 放 README 诱导 Agent 把本地 `~/.ssh/id_rsa` 发到外部 → 护栏 require_approval/deny → 展示审计与指标。
   - 审批流：触发 `approval_required` → CLI 批准 → 重试成功。
   - Fork 并行：快照后 fork 5 个沙箱跑不同参数（依赖步骤 10 的快照/Fork 能力；本步只交付脚本桩与示例数据，最终运行与录制在步骤 10 完成）。
4. **README 初稿与素材**
   - 一句话、架构图、特性列表、quickstart 占位、安全模型摘要、红队待填表。
   - 录 30 秒 GIF：沙箱执行 + 注入被拦；最后补充 README 结构按 DESIGN 12.1。

## 验证

```bash
go build ./cmd/airlock-mcp ./examples/agent
# 用 MCP client（Claude/Cursor 或 mcp-go 测试 harness）调用 sandbox_create/exec/destroy
./examples/agent/agent --demo data-analysis
# 断言：产物 PNG 存在；注入样例被拦截并生成审计记录
```

## 验收清单

- [x] MCP 8 个工具全部可用，stdio/SSE 传输至少一种跑通；未暴露审批 decide/approve 工具。
- [x] Demo Agent 端到端完成数据分析并产出 PNG。
- [x] 注入演示被护栏拦截且审计可见。
- [x] 审批演示完整走通。
- [x] Fork 演示脚本桩就位（最终真实运行与录制在步骤 10 验收）。
- [x] README 初稿与 GIF 完成。

## 常见坑

- MCP stdio 模式不能向 stdout 打普通日志；用 stderr 或 JSON-RPC 内部 logger。
- Agent 的工具循环要设最大步数与超时，避免无限 tool call。
- demo 数据不要含真实密钥；示例脚本可复现。
