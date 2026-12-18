# truth-harness · 反幻觉 AI 交付质检台

> **专治 Vibe Coding 与“拍脑袋项目”的 SHA-256 证据链验证引擎**
>
> 纯 Python 3.10+ 标准库零依赖（可选 `pypdf` 扩展）｜ MIT License © 2026 苏炜炜

**truth-harness** 将 `doc-forge-verifier`（文档与代码块完整性审计）、`ai-eval-arena`（引用锚定、防泄漏与回归门禁）和 `aiops-trust-kernel` 的 `pii_guard`（密钥与 PII 掩码防泄露）蒸馏为一个开箱即用的交付质检引擎：对任意 AI 生成的交付包执行六维反幻觉硬门禁，并把每一条判决、摘要与引用锚定进可离线复核的 **SHA-256 哈希链 JSONL 账本**。

## 为什么需要它

- AI 写的代码和报告往往“看起来很像真的”：漏页、未闭合引用块代码围栏、编造逐字引用、误把测试标签泄入训练集、报出 `NDCG=1.18` 或“拍脑袋 `99.9%`”、甚至在 README 里顺手粘入密钥和手机号。
- **truth-harness** 不相信口头总结，只认 **磁盘制品 + 逐字原文 + 指标硬边界 + 链式 SHA-256 摘要**；任意历史记录被篡改哪怕 1 个字符，`verify-chain` 立刻红灯告警。

## 架构总览

```mermaid
flowchart LR
    M["truth_manifest.json<br/>或自定义内联 JSON"] --> B["bundle.py<br/>统一加载与路径沙箱"]
    B --> G1["doc_integrity<br/>页码/围栏/链接/召回"]
    B --> G2["citation_grounding<br/>逐字引用核验"]
    B --> G3["secret_pii_scan<br/>密钥与 PII 拦截"]
    B --> G4["metric_honesty<br/>防泄漏/越界/回归"]
    B --> G5["claim_vs_code<br/>宣称与制品一致性"]
    B --> G6["diff_bloat<br/>静默截断/删标题/膨胀"]
    G1 & G2 & G3 & G4 & G5 & G6 --> L["evidence.py<br/>SHA-256 哈希链 JSONL 账本"]
    L --> R["reporter.py<br/>PR Markdown 证明书"]
    L --> W["server.py + static/index.html<br/>零 CDN 证据链质检墙"]
    L --> MCP["mcp_server.py<br/>BOM-safe MCP stdio (5 工具)"]
```

## 六维反幻觉门禁

| Gate | 检查内容 | 典型拦截项 |
| :--- | :--- | :--- |
| `doc_integrity` | 严格 UTF-8、U+FFFD/NUL、CommonMark 缩进与引用块嵌套围栏、`1..N` 连续页码、TODO/FIXME/TBD/PLACEHOLDER、本地链接/图片、原文→MD 词元召回率 | 缺页、未闭合 `> ``` `、死链、关键低召回 |
| `citation_grounding` | 中英文标点/空白归一化后核验逐字引文是否真实存在于被引用的源分块中，未命中时计算词元重叠率 | 编造引文、未知 `chunk_id`、无引用断言 |
| `secret_pii_scan` | 按最具体到最宽泛顺序扫描私钥头、Bearer、API Key（`sk-`/`ghp_`/`github_pat_`/`AKIA`/`AIza`/`xox*-`）、邮箱、18 位身份证（可选 Mod 11-2 校验）、银行卡（可选 Luhn）、手机号；对报告与账本仅写掩码与摘要指纹，避免对 64 位 SHA-256 十六进制串误报 | 明文密钥/PII 泄漏 |
| `metric_honesty` | 训练/测试 pair 与 user 重叠、`time` 切分未来时间戳泄漏、`uses_test_labels`、全局热门度与缺失 LOO 自减除、`AUC/NDCG/recall > 1` 或 `NaN/Inf`、LLM/RAG/RecSys/Robotics 基线回归与硬上下限、机器人原始轨迹净空/碰撞交叉校验 | 自泄漏、不可能指标、碰撞回退、轨迹造假 |
| `claim_vs_code` | 校验 README 中显式 `metric_claims` 与 JSON 证据制品点路径是否一致；自动识别未背书的百分比、`X/Y`、`0 errors` / `0 collisions` 与本地路径是否存在 | 幽灵指标、数值不符、缺失产物路径 |
| `diff_bloat` | 对比 `v1 -> v2` Markdown 文档或输出，提取代码围栏外标题，计算 `SequenceMatcher` 相似度与长度保留比 | 删减标题、静默截断（`<60%`）、低相似度/异常膨胀 |

## 实测对比：Honest vs AI-Slop（本机运行结果）

以下命令由仓库内置样本实际执行得到（Python 3.11.5）：

```powershell
python -m truth_harness.cli demo --output-dir var/demo_report
```

| Gate | `sample-honest-release-v2.0` | 得分 | 阻断/警告 | `sample-slop-release-v0.9-vibecoded` | 得分 | 阻断/警告 |
| :--- | :---: | ---: | :---: | :---: | ---: | :---: |
| `doc_integrity` | `VERIFIED` | 100.0% | 0 / 0 | `BLOCKED` | 16.7% | 5 / 0 |
| `citation_grounding` | `VERIFIED` | 100.0% | 0 / 0 | `BLOCKED` | 25.0% | 3 / 0 |
| `secret_pii_scan` | `VERIFIED` | 100.0% | 0 / 0 | `BLOCKED` | 66.7% | 3 / 0 |
| `metric_honesty` | `VERIFIED` | 100.0% | 0 / 0 | `BLOCKED` | 0.0% | 14 / 0 |
| `claim_vs_code` | `VERIFIED` | 100.0% | 0 / 0 | `BLOCKED` | 0.0% | 4 / 0 |
| `diff_bloat` | `VERIFIED` | 100.0% | 0 / 0 | `BLOCKED` | 0.0% | 2 / 1 |
| **总判决 / 退出码** | **`VERIFIED` / `0`** | **100.0%** | **0 / 0** | **`BLOCKED` / `1`** | **18.1%** | **31 / 1** |

- 账本节点数：Honest `11` 条（`valid=True`），Slop `12` 条（`valid=True`）。
- 1 字符篡改测试：对 Honest 账本副本 `seq=3` 的 `verdict` 修改 1 个字符后，`verify_chain_report()` 返回 `valid=False`、`broken_seq=3`、`reason="entry_hash_mismatch at seq 3 (content tampered)"`。
- 测试套件：`python -m unittest discover -s tests -p "test_*.py" -v` → **13 tests OK (7.795s)**。

> 注：`sample_slop_release` 中所有密钥、手机号、邮箱均为明显合成的演示假数据（如 `sk-FAKE00DEMO00NOTREAL01`、`13800138000`、`leak-demo@example.invalid`），且扫描报告与账本内只保存掩码与指纹，不落盘原始敏感值。

## 快速上手

```bash
# 1. 运行诚实交付 vs AI 幻觉交付对比 + 1 字符篡改测试
python -m truth_harness.cli demo --output-dir var/demo_report

# 2. 审计自定义交付包并导出 PR 证明书与 JSONL 账本
python -m truth_harness.cli audit path/to/truth_manifest.json \
  --md-out var/certificate.md \
  --json-out var/report.json \
  --ledger-out var/ledger.jsonl

# 3. 离线独立校验哈希链账本
python -m truth_harness.cli verify-chain var/demo_report/honest/ledger.jsonl

# 4. 启动零 CDN 交互式「证据链质检墙」（默认仅绑定 127.0.0.1:8787）
python -m truth_harness.cli serve --host 127.0.0.1 --port 8787

# 5. 启动零依赖 BOM-safe MCP stdio JSON-RPC 2.0 服务
python -m truth_harness.cli mcp-stdio
```

## MCP 工具清单（5 个）

可供 Claude / Cursor / Antigravity 在向用户提交交付前自检：

1. `truth_audit_bundle`：执行完整六维门禁并生成哈希链头摘要。
2. `truth_check_citation`：逐字核验引文与源文本分块。
3. `truth_scan_secrets`：扫描未脱敏密钥与 PII（返回值永不含原始明文）。
4. `truth_audit_metrics`：审计 ML/RecSys/LLM/RAG/Robotics 泄漏、越界与回归。
5. `truth_verify_chain`：校验 JSONL 文件、`entries` 或 `jsonl` 字符串的哈希链完整性。

## GitHub Actions 门禁片段

```yaml
- name: Run truth-harness delivery gate
  run: |
    python -m truth_harness.cli audit truth_manifest.json \
      --md-out var/pr_certificate.md \
      --ledger-out var/ledger.jsonl
    python -m truth_harness.cli verify-chain var/ledger.jsonl
```

完整工作流见 [.github/workflows/ci.yml](.github/workflows/ci.yml)。

## 单机适用范围与安全边界

- 面向单机 CLI、本地研发自检、CI 门禁与本机回放演示；Web 质检墙默认绑定 `127.0.0.1`，不内置多租户鉴权或公网 TLS 终结。
- `server.py` 强制零外部 CDN、严格 CSP 与全字段 HTML 转义（`esc()`），仅提供内置样本与内存级 `/api/audit-inline`、`/api/verify-chain`，**不暴露**宿主机任意文件路径读取接口。
- `bundle.py` 对 manifest 中引用的相对路径强制执行 `resolve_inside_bundle()`，阻止 `../` 路径穿越。
- 可选 PDF 原文提取需要安装 `pip install -e ".[pdf]"`（`pypdf>=4.0`）；核心全部能力零第三方依赖。
- 哈希链（SHA-256 `prev_hash -> entry_hash`）用于检测历史记录篡改；若需防整链重算与身份不可抵赖，应配合外部签发存储（如 Git tag / CI artifact 签名或 WORM 存储）使用。
