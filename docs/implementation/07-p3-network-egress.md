# 07 — P3 网络与出口管控（第 7 周）

对应 DESIGN.md：4.11、6.6、6.8 红队 15–19（#14 的 seccomp 部分在步骤 03 完成）。

> **实现更新（加固后）**：下面的步骤保留了当初的设计叙述；当前实现已改为
> 每 worker 独立的 nft 表 `airlock_<tag>`、veth 前缀 `al<tag>-*` / `sb<tag>-*`
> （tag = sha256(worker-id) 前 4 位 hex），默认 IPAM 网段按 worker 派生
> （10.16–215.0.0/16，可用 `--network-cidr` 覆盖），nft 规则只允许本 worker
> 网段访问代理端口；Detach/GC 只处理本 worker 拥有的对象。egress proxy 的
> CONNECT 还要求 TLS SNI 与目标 host 一致（非 TLS 默认拒绝），字节配额是
> 每沙箱/每日在 worker 内原子共享的硬上限。详见 `docs/threat-model.md`。

## 目标

完成沙箱网络两种模式：`none`（默认无网）与 `proxy`（仅通过宿主 egress 代理按域名白名单出网），并具备 SSRF/DNS rebinding 防护、字节计量与审计。

## 范围

- 做：netns 配置、veth/IPAM、nftables、egress proxy（HTTP + CONNECT）、域名白名单、IP 校验与钉住、计量、审计、测试。
- 不做：DNS stub（MVP 省略）、TLS 内容审查、模块化其他代理。

## 前置

- 完成 06；worker 运行在 Linux root 环境，nftables 可用。

## 产物

```
internal/native/netns/    # veth、IPAM、路由、nftables
internal/egress/          # proxy、allowlist、IP 校验、计量
cmd/egress-proxy/         # 独立进程入口（也可 worker 内嵌）
internal/control/egress/  # 策略读取与审计
deploy/nftables.conf      # 规则示例
```

## 实施步骤

1. **netns 与 veth**
   - init 以 `CLONE_NEWNET` 启动；`none` 模式只置 `lo` up，无路由。
   - `proxy` 模式：worker 创建 veth pair `airlock-<id 前 6 位>`（宿主，14 字节）↔ `sb-<id 前 6 位>`（沙箱，9 字节）；接口名 ≤ `IFNAMSIZ-1`=15 字节；短 ID 冲突时在 IPAM 维护 id→接口名映射并换哈希后缀（保持 `airlock-` 前缀供 nftables 匹配）；把沙箱端移入 init 的 netns（netlink `IFLA_NET_NS_PID` 或 `LinkSetNsPid`）。
   - 配置 IP：IPAM 按 /30 块分配，**宿主端 = 块首+1、沙箱端 = 块首+2**（如块 `10.200.0.4/30` → 宿主 `10.200.0.5`、沙箱 `10.200.0.6`）；沙箱端设 `<sandbox_ip>/30`、`lo` up、默认路由经 `<host_ip>`；宿主端设 `<host_ip>/30` up；**不开启 ip_forward**。
   - IPAM：每 worker 一个网段（如 10.200.0.0/16 分 /24），内存位图按 /30 块分配（规则同上），耗尽返回 `no_capacity`。
   - 销毁删除 veth、回收 IPAM；worker 启动 GC 残留 `airlock-*`。
2. **nftables**
   - input 链仅对 `iifname "airlock-*"` 的流量做默认 drop，只允许访问宿主代理监听端口（如 `tcp dport 3128`）；不影响宿主其他接口。
   - 代理监听 `0.0.0.0:3128`（不能绑 127.0.0.1，否则 veth 流量不可达）；宿主防火墙/nft 须保证非 `airlock-*` 接口不可访问 3128（或只绑定 veth 网段地址）；可加 mac 绑定防 IP 欺骗。
   - 规则删除与 veth 生命周期绑定；异常退出后启动 GC。
3. **egress proxy**
   - 仅接受来自 `airlock-*` 网段的连接（检查 `RemoteAddr`）。
   - 支持 `CONNECT host:port`（默认仅 443 或策略指定端口）与普通 HTTP 绝对 URI；只做字节隧道，不终止 TLS。
   - 域名白名单按租户/模板/沙箱策略合并，精确或后缀匹配；不在列表 → 403 + 审计 `egress_denied`。
   - **SSRF 防护**：解析全部 A/AAAA → IPv4-mapped IPv6 归一化 → 逐一校验并拒绝 loopback、私网、链路本地/元数据（169.254.169.254）、100.64/10、0.0.0.0/8、multicast、保留/测试网段、IPv6 ULA/link-local/loopback/未指定；任一不过即拒绝；拨号直接用已校验 IP（防 DNS rebinding/TOCTOU），并校验 `RemoteAddr`。
   - 超时：连接/空闲超时、每沙箱并发连接上限。
4. **注入与计量**
   - 在 `exec_req` env 注入 `HTTP_PROXY=http://<host_ip>:3128`、`HTTPS_PROXY`、`NO_PROXY=`，并同时设置小写 `http_proxy/https_proxy/no_proxy`（部分工具只读小写）；不提供 DNS（工具走代理远端解析）。
   - 按租户/沙箱统计上下行字节与请求数，写 `usage_daily`/审计；超 `egress_bytes` 配额返回 403/429。
   - 拒绝原因枚举：`not_allowlisted`、`private_ip`、`metadata_ip`、`invalid_host`、`port_not_allowed`、`quota_exceeded`、`connect_timeout`。
5. **测试**
   - 直连公网 IP 失败（无路由/被 nft 丢弃）。
   - 白名单域名经代理成功；非白名单 403；metadata/私网/`127.0.0.1`/`::1` 403。
   - 本地可控 DNS/解析器模拟 DNS rebinding 验证校验逻辑。
   - 计量与审计落库、指标可见。

## 验证

```bash
go test -race ./...
make test-integration
# 从沙箱 netns 内发起（代理只接受 airlock-* 网段来源；在宿主直连 127.0.0.1:3128 会被 RemoteAddr 校验拒绝）：
#   sandbox$ curl -x http://<host_ip>:3128 https://pypi.org/simple/
# 红队 15–19 场景自动化断言（#14 在步骤 03）
```

## 验收清单

- [x] `none` 模式沙箱无外网路由。
- [x] `proxy` 模式：白名单域名成功、非白名单 403、metadata/私网 403 且审计有记录。
- [x] 白名单域名重绑定到私网 IP（DNS rebinding）场景被拦截。
- [x] 直连公网 IP 失败。
- [x] egress 字节指标与 `usage_daily` 正确累加，配额生效。
- [x] 销毁后 veth/nft 规则/IPAM 回收；worker 重启 GC 无残留。
- [x] nftables 规则不影响宿主其他入站流量。

## 常见坑

- `airlock-*` 的 drop 必须只匹配沙箱接口，别写成全局 input 默认 drop。
- 代理解析域名后必须拨已校验 IP，不能二次解析。
- 核心 nftables/网络配置在 root 下做；涉及 `setns` 的 Go 代码注意 `LockOSThread`。
- worker 容器 profile 下 veth/nftables 位于 Docker Desktop 的 Linux VM 内核里，同样需要 `privileged`/`CAP_NET_ADMIN`；容器内没有 `nf_tables` 时 `proxy` 模式必须在自检阶段失败并提示，不能静默回退。
- 白名单域名也可被滥用外传，残余风险写入 threat-model。
- 不要在宿主用 `curl -x http://127.0.0.1:3128` 做验证（会被 RemoteAddr 校验拒绝，测试必须从沙箱 netns 发起，或显式打开 dev 开关）。
