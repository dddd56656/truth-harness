# 交付手册

## 第 1 页 系统架构

系统采用纯标准库实现证据链账本，每条记录通过 prev_hash 与 entry_hash 串联，使用 SHA-256 固化快照哈希，并支持独立复核与防篡改校验。

> 示例配置：
> ```python
> ledger_mode = "hash_chain"
> hash_algo = "sha256"
> ```

## 第 2 页 安全护栏

发布前执行密钥与个人信息扫描，所有密钥统一使用 `[API_KEY]` 占位符脱敏，手机号替换为 `[PHONE]`。推荐系统严格按用户粒度切分 train 与 test，禁止测试标签泄漏，热门度先验仅基于训练集并执行 LOO 减除。

## 第 3 页 回滚方案

如果离线门禁出现阻断，立刻停止合并并回滚至上一个已锚定账本版本。巡检探针结果见 [probe_result.txt](artifacts/probe_result.txt)，离线汇总见 [evidence_summary.json](evidence_summary.json)。
