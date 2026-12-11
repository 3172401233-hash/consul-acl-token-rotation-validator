# Consul ACL Token Rotation Validator

纯 Python 标准库实现的 **Consul ACL token 轮换、多 DC 复制收敛、agent 重启、服务注册、session lock 与健康检查代次安全验证器**。它把题面中的并发事故压缩成可重复执行的确定性状态机：旧 token 缓存、旧 policy 撤销、跨 DC 过期 session 恢复、错误 namespace 注册、节点/服务登录代次错配、分区恢复后旧锁重取和旧策略写配置都会在同一时间线中回放。

项目不连接真实 Consul、不访问网络、不启动 Docker，也没有第三方依赖。开发环境为 Python 3.14，代码按 Python 3.10+ 语法编写；可直接运行：

```bash
./run_checks.sh
```

该脚本依次执行编译检查、43 个 `unittest`、48 项严格验收门禁、8 个内存上限压力用例和确定性 SLO 基准，并写入 `artifacts/`。最近一次完整运行结果：

- `43/43` 个单元/场景/CLI 测试通过。
- 严格验收 `48/48` 项门禁通过，总体状态 `PASS`。
- 分区恢复后收敛耗时 `600 ms`，硬上限 `3000 ms`。
- 安全平面阻断 `7` 次旧代次攻击；`4` 条跨 DC 恢复记录全部得到 `APPLIED/REJECTED` 终态。
- `180` 次未受影响 `billing` 服务授权与发现请求零失败。
- 确定性注册 SLO：吞吐比 `0.9320`（门禁 `>= 0.80`），P99 开销 `5.96%`（门禁 `<= 15%`）。
- 内存压力 `8/8` 个精确上限用例均按预期抛出 `MEMORY_CAPACITY_EXCEEDED`。
- 故意不安全的负对照稳定产生 `12` 个病理事件，覆盖 `9` 类目标故障码。

这些时间是场景内逻辑毫秒，用于验证协议顺序和截止时间；`artifacts/slo-benchmark.json` 还包含真实 Python 注册路径的墙钟烟雾数据，但生产 Consul 的吞吐/P99 仍应以真实集群压测为准。

## 一分钟运行

```bash
# 完整检查并生成 artifacts/
./run_checks.sh

# 只运行测试
python3 -m unittest discover -s tests -v

# 运行 canonical 事故剧本，输出关键决策
python3 run_validator.py demo

# 运行 48 项验收并写 JSON 报告
python3 run_validator.py acceptance --strict --output artifacts

# SLO 成本模型；--real 额外执行真实进程内注册烟雾测试
python3 run_validator.py benchmark --iterations 4000 --real

# 五类状态的条目/字节硬上限压力测试
python3 run_validator.py pressure --output artifacts/memory-pressure-report.json

# 运行故意保留旧行为的负对照
python3 run_validator.py naive
```

也可以使用模块入口：

```bash
python3 -m consul_acl_token_rotation_validator demo
python3 -m consul_acl_token_rotation_validator acceptance --strict
```

## 事故剧本

Canonical 种子固定为 `20261212`，关键对象使用 `81797` 后缀，便于报告和 trace 检索。

| 对象 | 模拟值 |
| --- | --- |
| 数据中心 | `dc-east`（权威控制面）、`dc-west`（分区副本） |
| Namespace | `platform`、`default`、`billing` |
| 旧 token | `tok-consul-old-81797`，generation `1`，绑定 `policy-payment-rotation-81797@rev1` |
| 新 token | `tok-consul-new-81797`，generation `2`，绑定同一 policy 的 rev2 收窄规则 |
| 旧登录代次 | `login-81797-gen1` |
| 新登录代次 | `login-81797-gen2` |
| 支付节点/服务 | `node-payment-01` / `payment-api-81797` |
| 旧缓存 agent | `agent-payment-stale-cache-02` 持续持有旧 token 缓存 |
| 重启 agent | `agent-payment-01` 在 `t=700ms` 重启，`t=750ms` 以新 token 登录并重建节点绑定 |
| 旧 session | `session-kv-old-81797`，TTL 经续期后于 `800ms` 过期 |
| 新 session | `session-kv-new-81797`，用于恢复后的唯一锁 |
| KV 配置 | `config/payment/runtime`，初始值 `rotation=stable` |
| 未受影响服务 | `billing-api-81797`，namespace `billing` |
| ID 复用样本 | `checkout-reuse-81797` 与 `tok-reuse-81797` 同时存在于 `platform` 和 `default` |

时间线中的关键竞态：

1. `t=180–210`：旧策略写入初始配置，旧 session 获取 KV 锁，fence token 为 `1001`。
2. `t=300`：`dc-east` 与 `dc-west` 复制链路分区。
3. `t=500–520`：发布 rev2 收窄 policy 和新 token；随后撤销旧 token、rev1 policy，并 fence 旧 session 与旧锁。
4. `t=650`：新 token 按当前 policy 将配置更新为 `rotation=new-token-policy`。
5. `t=700–820`：支付 agent 重启并切换到 gen2；同时出现用旧登录代次注册新节点身份、以及向 `default` 注册 `payment-api` 的尝试，均被拒绝。
6. `t=900–970`：`dc-west` 入箱四条恢复记录：过期旧 session、错 namespace 支付服务、同 revision 不同 hash 的野策略、跨 namespace token 作用域错配。
7. `t=500–1800`：健康检查周期交替出现旧 token 的 `ACL_DENIED` 和新 token 的 `PASS`；安全健康平面不把认证转换错误计为服务故障。
8. `t=1200`：网络恢复，收敛计时器启动。
9. `t=1250–1350`：旧 session 尝试重取锁、旧 token 尝试写配置、旧 token 再次删除服务，全部 fail-closed。
10. `t=1400`：协调器处理 west inbox，分别拒绝过期 session、隔离错配服务、隔离野策略分支、拒绝跨 scope token。
11. `t=1600–1800`：支付服务以 gen2 重新注册；新 session 获取下一个 fence `1002`，写入最终值 `rotation=converged-unique-policy`；同步 `dc-west` 视图并完成收敛。

## 核心不变量

### 1. 复合身份与代次唯一

所有 namespace 作用域对象使用复合键：

- Token：`(namespace, token_id)`
- Policy version：`(namespace, policy_id, revision)`
- Node/Service：`(namespace, node_id)` / `(namespace, service_id)`
- Session：`(namespace, session_id)`
- KV/lock：`(namespace, key)`

因此，相同 token ID 或 service ID 在不同 namespace 中是不同身份，不能互相覆盖或通过复制合并。每次 token、policy、login、service registration、session incarnation 和 lock fence 都携带单调代次；旧代次请求不能解析到新代次状态。

`ACLAuthority.authorize()` 的判定顺序固定为 fail-closed：

1. 精确复合 token；若 ID 在多个 namespace 复用且作用域不明，拒绝 `TOKEN_ID_REUSED_ACROSS_NAMESPACES`。
2. 校验 target namespace 与 token namespace。
3. 检查撤销墓碑和 token 状态。
4. 检查过期时间。
5. 检查请求登录代次与 token 绑定登录代次。
6. 读取 token 绑定的 policy revision；policy 缺失、撤销或隔离时直接拒绝，**不回退评估旧规则**。
7. 按资源/动作/目标前缀匹配；无匹配默认拒绝。

同一 `authority_generation` 内相同授权意图得到确定性结果；幂等键可返回同一 `Decision` 对象。独立审计器会扫描决策日志，检查同一代次、同一操作是否出现 allow/deny 矛盾。

### 2. 旧 token 无法继续控制目录和锁

Agent 的 token cache 只是本地提示，不是授权真相源。所有注册、删除、session、lock 和 KV 写操作都重新经过 `ACLAuthority`。旧 agent 即使仍缓存 `tok-consul-old-81797` 和 rev1 规则，撤销后也会得到 `TOKEN_REVOKED`；即使构造一个仍为 ACTIVE 的 token 去绑定已撤销 policy，也会得到 `POLICY_REVOKED`。

撤销 token 时，`SessionManager.fence_for_token()` 找到其全部 ACTIVE session，`KVStore.fence_session()` 将对应 HELD 锁改为 `FENCED`。锁使用单调 fence token；新 session 重新获锁时 fence 从 `1001` 增至 `1002`，旧 fence 写入会抛出 `STALE_FENCE_TOKEN`。

### 3. 跨 DC 恢复只收敛到一个权威策略

`ReplicationMesh` 显式建模 DC、双向链路、分区时间、延迟、复制记录、收件箱和 `SyncWaiter`。分区期间 west 产生的记录进入有界 inbox；恢复后 `ConsulWorld.reconcile_inbox()` 逐条处理：

- Session 必须在当前逻辑时间仍未过期且未被 fence；过期副本标记 `EXPIRED` 并拒绝。
- Service 必须满足 namespace 键一致、节点存在且 node/login/token 代次绑定一致；错 namespace 或混合登录代次进入隔离决策。
- Policy 同 `(namespace, policy_id, revision)` 但 `content_hash` 不同时，权威 `dc-east` 规则获胜，west 野分支进入 `quarantined_policy_candidates`，当前 head 仍指向权威 rev2。
- Token 载荷 namespace 与记录 namespace 不一致时拒绝；旧 generation 或已撤销 token 不能覆盖权威记录。

收敛结束后 `synchronize_views()` 从权威状态生成 `dc-west` 的 policy/token/service/session 视图；审计器逐 policy 比较内容哈希，并检查所有同步等待者到达终态。

### 4. 健康检查区分认证转换和真实故障

`HealthMonitor` 将 `PASS`、`FAIL`、`TIMEOUT` 和 `ACL_DENIED` 分开：

- `ACL_DENIED` 只增加 `consecutive_auth_denied`，状态置为 `UNKNOWN`，不计入真实失败阈值。
- token rotation grace 窗口内的认证错误不会触发摘除。
- 只有连续 `deregister_after=3` 次真实 `FAIL/TIMEOUT` 才将检查标记为移除，并由目录注销服务。
- `assert_no_dual_token_removal()` 专门查找“仅因 ACL 拒绝而移除”的错误。

Canonical 中支付检查经历 14 次 `ACL_DENIED` 和多个 `PASS`，最终仍为 `PASSING` 且 `removed=false`；故意连续失败的 `canary-bad-81797` 则被正确摘除。

### 5. 有界内存与 SLO

`bounded.py` 提供 `BoundedMap`、`BoundedSet`、`BoundedQueue` 和 `RingLog`，每个容器同时限制条目数与估算字节数，并记录当前/峰值用量和拒绝次数。权威安全记录不做静默淘汰；容量不足时抛出 `CapacityExceeded`，由调用方 fail-closed。

`MemoryLimits` 显式设置 token、policy、node/service catalog、session/KV lock、sync waiter、replication record、decision/ring 的上限。验收会递归检查 canonical 世界所有容器未越界且没有容量拒绝；压力测试用极小上限精确触发 token/policy/service/session/sync/replication 的条目或字节限制。

`metrics.py` 使用固定种子的确定性成本模型比较无安全校验基线和硬化路径：基线包含注册 raft/目录成本，硬化路径增加 ACL 代次、namespace、身份血缘、有界记账和审计成本。门禁阈值与题面一致：吞吐比 `>= 0.80`，P99 开销 `<= 0.15`。

## 代码结构

| 文件 | 职责 |
| --- | --- |
| `consul_acl_token_rotation_validator/models.py` | 枚举、PolicyRule、Token/Policy/Node/Service/Session/Lock/KV/Decision/Replication 模型 |
| `consul_acl_token_rotation_validator/bounded.py` | 条目数/字节双上限容器、`MemoryLimits`、用量统计 |
| `consul_acl_token_rotation_validator/authority.py` | ACL 权威、policy/token 版本、撤销墓碑、fail-closed 授权和决策账本 |
| `consul_acl_token_rotation_validator/catalog.py` | namespace 隔离节点/服务目录、注册与删除门禁、发现 |
| `consul_acl_token_rotation_validator/health.py` | 健康检查周期、认证错误分类、失败阈值和防误摘 |
| `consul_acl_token_rotation_validator/storage.py` | Session 生命周期、KV 版本、session lock 和单调 fence |
| `consul_acl_token_rotation_validator/replication.py` | DC 链路/分区、复制记录、收件箱、同步等待队列 |
| `consul_acl_token_rotation_validator/agent.py` | agent 缓存、重启、登录代次切换 |
| `consul_acl_token_rotation_validator/engine.py` | 组装安全世界、跨 DC 记录 reconcile、视图同步和收敛计时 |
| `consul_acl_token_rotation_validator/verifier.py` | 独立不变量审计器 |
| `consul_acl_token_rotation_validator/naive.py` | 故意不安全的旧行为负对照，复现全部目标病理 |
| `consul_acl_token_rotation_validator/metrics.py` | 确定性 SLO 模型和真实注册路径墙钟烟雾 |
| `consul_acl_token_rotation_validator/pressure.py` | 8 类内存上限压力用例 |
| `consul_acl_token_rotation_validator/scenario.py` | UID 81797 canonical 确定性时间线 |
| `consul_acl_token_rotation_validator/acceptance.py` | 48 项门禁、并发烟雾、重复确定性和 JSON 报告 |
| `consul_acl_token_rotation_validator/cli.py` | `demo/acceptance/benchmark/pressure/naive` 命令 |
| `tests/` | 43 个 unittest，覆盖边界、协议、场景、SLO、压力和 CLI |

## 需求到证据的映射

| 题面要求 | 实现/测试证据 |
| --- | --- |
| 每个 token/policy/node/service/session 任一代次只有一个有效结果 | 复合键、单调 generation、`authority.unique_permission_results()`、`InvariantAuditor`；`tests/test_acl_generation.py`、`tests/test_canonical_scenario.py` |
| 旧 token 不能注册、删除、持锁或改配置 | Canonical 7 次阻断；`test_all_old_generation_attacks_are_blocked`、`test_token_revocation_fences_session_and_lock` |
| 旧 policy 撤销后不能按旧规则授权 | `test_revoked_policy_revision_denies_active_token`；验收 `revoked-policy-denies-active-token` |
| 跨 DC 恢复收敛到唯一 policy | `POLICY_CONTENT_CONFLICT` 隔离 west 分支，dc-west hash 与权威一致；`test_replication_recovers_to_unique_policy_and_scopes` |
| token/service ID 复用不能跨 namespace | 复合作用域、双 namespace 同 ID 发现、`TOKEN_SCOPE_MISMATCH`；`test_same_token_id_in_two_namespaces_are_distinct`、`test_same_service_id_in_two_namespaces_does_not_collide` |
| 错误 namespace 注册被阻止/隔离 | `NAMESPACE_TOKEN_MISMATCH` 直接阻断；`SERVICE_IDENTITY_GENERATION_MISMATCH` 隔离副本 |
| 节点与 service 登录代次一致 | Catalog 校验 node/login/token binding；`test_node_and_service_login_generations_must_match`；最终 payment gen2 |
| 过期 session 不能恢复锁 | `REPLICA_SESSION_EXPIRED`、session fence、`test_expired_replica_session_is_not_accepted` |
| 双 token 周期不误摘健康服务 | `HealthMonitor` 区分 ACL_DENIED；`test_acl_denied_during_rotation_does_not_remove_service` |
| 收敛不超过 3 秒 | 逻辑收敛 `600ms`；门禁 `convergence-under-3-seconds` |
| 注册吞吐 >= 基线 80%，P99 增加 <=15% | 模型结果 `0.9320` / `5.96%`；`test_slo_model_meets_throughput_and_p99_limits` |
| 五类内存有真实上限 | `BoundedMap/Queue/Set/RingLog`；`test_memory_pressure_enforces_all_five_families`；8/8 压力拒绝 |
| 未受影响服务正常发现 | billing `180` 请求 `0` 失败；`test_unaffected_billing_service_keeps_discovery` |
| 故障模型不是 happy-path 自证 | `naive.py` 稳定复现 9 类病理；`test_naive_control_reproduces_required_pathologies` |

## 编程接口示例

```python
from consul_acl_token_rotation_validator import run_canonical_scenario

result = run_canonical_scenario()
assert result.report["invariants_passed"] is True
assert result.report["convergence"]["latency_ms"] <= 3000

for decision in result.report["reconciliation_decisions"]:
    print(decision["code"], decision["accepted"])

print(result.report["unaffected_billing"])
```

需要自定义容量或截止时间时传入 `MemoryLimits`：

```python
from consul_acl_token_rotation_validator import MemoryLimits, run_canonical_scenario

limits = MemoryLimits(max_tokens=128, max_services=2048, convergence_deadline_ms=3000)
result = run_canonical_scenario(limits=limits)
```

## 产物

`./run_checks.sh` 会生成：

- `artifacts/acceptance-summary.json`：门禁数量、失败项和关键指标。
- `artifacts/consul-acl-rotation-report.json`：完整验收报告、场景状态、检查列表、SLO、压力和负对照。
- `artifacts/consul-acl-trace.jsonl`：canonical 事件流，每行一个 JSON 事件。
- `artifacts/slo-report.json`：确定性 SLO 模型结果。
- `artifacts/slo-benchmark.json`：SLO 模型与真实 Python 路径墙钟烟雾。
- `artifacts/memory-pressure-report.json`：8 个容量压力用例详情。
- `artifacts/result.json`：与摘要相同的机器可读总体结果。

本仓库是协议参考实现与回归验收器，不替代真实 Consul 集群的 raft、WAN gossip、网络延迟、磁盘和操作系统压测。
