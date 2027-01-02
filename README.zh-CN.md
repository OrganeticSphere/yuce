# YuCe（玉策）

**面向 AI 智能体团队的确定性证据控制内核。**

[English README](README.md) · [日本語](README.ja.md)

## 0.3.6
历史收据证明写入，签章时的依据状态与当前执行权限须分别检查。只有获准查看全部状态的读者才能接收 `--with-status`。单条签名说明使用 `--recipient`。无法确认最新权限时禁止执行。
在 `subjects.json` 中单独设置 `scribe`，使用 `SBGK_SCRIBE_TOKEN` 和 `--scribe-pubkey`。停止桥接进程后调用 `audit_seal`，再检查 L2。私钥放在导出目录之外。

## 它解决什么问题

在 RAG 和智能体系统中，常见的问题是“引用失效”：来源文档更新、作废或被撤回，但之前基于它写出的结论、报告和记忆仍会被继续使用。更新索引只能让新的回答不再引用旧文档，已经产出的结论并不会自动失效。

YuCe 处理的是后半段：**某条证据被撤回后，哪些已被接受的结论失去了依据。**

- 智能体提交的每条引用，内核都按字节在分配给它的那段原文中核对，对不上就拒绝写入。
- 每条结论都会登记自己依据了哪些引用。证据被撤回时，内核按规则找出以它为依据的结论，其余结论保持不变，**不需要让模型判断撤回影响了哪些结论**。
- 所有被接受的内容都会写入带哈希链的日志。它是预写日志（write-ahead log）：每条记录先写入磁盘并完成同步，之后内核才改变状态，智能体才收到回复。服务在运行中为日志加封印，封印可以签名。任何人都可以不依赖模型，用回执或签名检查点核验公开日志。

内核用 Rust 编写，本身不调用任何模型。任何模型驱动的智能体都可以作为 MCP 客户端接入。

## 使用二进制发行包

解压后进入该目录，在 Linux 或 macOS 上运行 `./yuce --version`，在 Windows PowerShell 中运行 `.\yuce.exe --version`。
包内的中、英、日文指南和[适用范围](LIMITATIONS.md)均可离线阅读。示例日志、示例程序和指向其他目录的链接请参阅[同一版本的源码](https://github.com/OrganeticSphere/yuce)。

## 检查工具调用有没有得到回复（0.3.6）

启用事件记录后，MCP 桥会将请求与 `response` 配对，或以 `no_response` 记录未收到回复的原因。
此时工具是否已经执行操作仍然未知。重试有副作用的操作之前，请先检查接收方。

新日志仍默认采用 `r2r-audit-rules/5`。在创建日志时，通过 `--scribe-pubkey` 或
`--external-excerpt-bytes` 启用 `r2r-audit-rules/6`。按配置示例
连接桥接器并封印日志，然后在源码根目录运行以下命令。请替换示例路径，并另行保管可信检查点与验证公钥。

```sh
node verifier/yuce-verify/dist/yuce-verify.mjs tape tape --wal run.wal --json
```

在使用规则 6 的新服务器上，带明确 ID 的 Swarm 提交中断后可查询 `audit_submission_status`。
`INCOMPLETE` 时可能已有部分记录生效，请先核对日志。移除本地数据不会撤回证据，也无法抹去已有副本。

## 撤回证据后复核结论（0.3.4）

在源码根目录运行以下命令。请先确保命令行能找到 YuCe 0.3.6。示例使用合成日志。

```sh
yuce audit-snapshot --wal crates/sbgk-core/tests/data/audit_snapshot_reg05/s_post.wal --target "@af21e030ff8d0d42" --max-records 16 --max-bytes 65536
```

在 `cone_prov.records` 中找到 ID 以 `af21e030ff8d0d42` 开头的结论。此时 `grounded: false`。把文件名换成 `s_pre.wal` 后再次执行，原来的结论显示 `grounded: true`。依据被撤回，结论需要复核，历史记录仍然保留。

- `audit-snapshot/1` 从同一个经过核验的日志状态返回 `active_claims`、`weakened`、`fallen` 和 `cone_prov`。有备选依据的结论失去一项依据后仍可能成立。摘要只沿有效路径引用原文。
- `--target` 可重复使用，接受完整 ID，或 `@` 加 16 位无歧义的小写十六进制前缀。省略时读取完整快照。大型日志建议指定目标并设置 `--max-records` 和 `--max-bytes`。超限时返回 `SNAPSHOT_LIMIT_EXCEEDED`，不返回部分数据。目标只限定 `cone_prov`。`--max-records` 限制其中的记录数，`--max-bytes` 限制整个快照。`active_claims`、`weakened` 和 `fallen` 覆盖整份日志，可能包含其他记录的 ID。
- 执行动作前，把上次返回的值传给 `--expect-run-id` 和 `--expect-wal-head` 重新读取。出现 `HEAD_MISMATCH`、`RUN_ID_MISMATCH` 或其他错误时应停止操作。复核成功后到外部动作执行前，日志仍可能变化。
- MCP 工具 `audit_snapshot` 可传入 `targets`、`expect_run_id`、`expect_wal_head`、`max_records` 和 `max_bytes`。`audit_more` 读取原快照的后续页面。要确认最新状态，请重新请求快照。[Python 客户端](clients/python/README.md) 提供 `snapshot()` 和支持上述一致性检查的 `record()`。

执行 `SUMMARIZE` 时，请直接引用任务中显示的有效观察记录 ID。结论可以通过其他结论获得支持，但摘要包含 `v2.3.1` 等版本号时，只引用中间结论可能返回 `NO_EVIDENCE`。应引用包含该标识符的原文观察记录。

快照和默认单条读取均隐藏已撤回观察记录的引文。原始日志、副本和转述仍可能包含原文。详见[适用范围](LIMITATIONS.md)。

## 0.3 新增

- **重复引用的定点、备选依据与批量流式写入（0.3.3）。** 在 0.3.3 默认启用的规则 `r2r-audit-rules/5` 下，观察记录和文本撤回可以用字节偏移（`quote_at`）指定重复文本中的某一次出现而不影响其余位置；结论可以声明 `basis_rule: "any"`（至少两条依据），只要仍有一条依据有效就继续成立，并把失效的备选依据标为 `weakened`。`yuce audit-stream batch` 可在单进程内批量写入多步流式指令而无需逐步重放日志，内核采用 256 分片写时复制（CoW）状态结构消除长日志写入的二次方复制开销；编程智能体技能 `skills/exact-quote-evidence-journal` 升级至 `1.0.5`。
- **带作用范围的概念（0.3.2）。** 在规则 `r2r-audit-rules/4` 下，日志可以接收 `concept`、`definition` 和 `same_as` 记录；结论可以标明它所谈的概念，每个概念带有作用范围（具名的轴，例如器官或细胞系）和极性：`asserted`、`negated` 或 `excluded`。内核只比较写入者写下的内容，不阅读文本：除非两条结论都在同一作用范围内把该概念标为 `asserted`，否则它们之间的 `same_as` 会被拒绝。概念记录目前不决定任何事：`same_as` 只是一条会成立或失效的记录，不会在撤回的级联中把结论合并。
- **后来的封印延续先前的封印（0.3.2）。** `yuce audit-consistency` 按 RFC 6962 / RFC 9162 证明后一个封印的树延续了前一个封印的树，`yuce audit-consistency-verify` 无需日志即可核验该证明。`yuce audit-checkpoint` 把封印写成 C2SP `tlog-checkpoint`，`yuce audit-witness-verify` 用你信任的密钥核验见证者在其上的联署（`tlog-cosignature`，Ed25519）。它保护的是把先前封印保存在写入者无法触及之处的接收方；内核本身不运行见证服务。
- **多份日志的切面与观察报告（0.3.1）。** 多方各自保存日志；`yuce audit-cut` 在指定的封印处把它们连同彼此之间的导出绑定在一起，接收方可以离线核验整个包。`yuce audit-observation` 为每条结论给出三条相互独立的轴（依据、争议、时间），从不合并为一个分数。
- **随来源到达而写入的日志（0.3.0）。** `yuce audit-stream` 无需服务器即可逐步写入日志；来源可以稍后到达，也可以以同名的新版本再次到达，届时会被重新阅读。在规则 `r2r-audit-rules/4`（自 0.3.0 起引入；0.3.6 中仍可用 `--rules r2r-audit-rules/4` 选择）下，结论也可以依据其他结论。
- **`yuce-verify` 0.3.6。** 独立核验器检查以上全部内容：`r2r-audit-rules/5`（`quote_at` 与 `basis_rule: "any"`，修正案 7）、概念记录、一致性证明、见证联署、切面包和观察报告，并在每个封印处重新计算撤回的级联。
- **通过 pip 安装服务器。** `pip install organetic-yuce` 在 Windows、Linux 和 macOS 上安装 `yuce` 命令（见[快速开始](#快速开始)）。

0.2 带来的功能仍然保留：什么失去了依据及原因（`yuce audit-read fallen`）、单条结论的凭证（`yuce audit-proof`、`yuce audit-proof-verify`）、文档的覆盖情况（`yuce audit-read coverage`）、日志旁的 SQLite 索引（`yuce audit-index`），以及 W3C PROV-O 来源记录（`yuce audit-prov`）。完整变更见 [CHANGELOG.md](CHANGELOG.md)，限制见 [LIMITATIONS.md](LIMITATIONS.md)。

## 一分钟演示：撤回一条来源，无需模型，无需 API 密钥

```bash
python examples/revoke-and-replay/demo.py --bin path/to/yuce --html inspector_report.html
```

三个读者智能体和一个所有者，围绕 MCP 规范中的一页内容走完六个步骤：

1. 改动了一个字节的引用被拒绝，不会写入任何内容。
2. 两条逐字节一致的引用及各自对应的结论被接受，并返回回执。
3. 所有者撤回第一条引用：基于第一条引用的结论失去依据，基于另一条引用的结论保持不变。
4. 停止服务并在同一份日志上重启：重放后根哈希相同，两个状态也相同。
5. 改动了一个字母的日志副本在启动时被拒绝。
6. 无需启动服务，`yuce audit-verify` 用停止前保存的回执核验日志：原日志通过，被改动的副本被拒绝。

打开 `inspector_report.html`，可离线查看内核在每一步的响应。

## 快速开始

- 发布页提供 Linux、macOS 和 Windows 的二进制文件及 SHA-256 校验值：校验并解压后运行 `yuce --help`。
- 或从 PyPI 安装服务器：在 Windows（x86_64）、Linux（x86_64，glibc 2.35 及以上）和 macOS（arm64、x86_64）上，它会安装 `yuce` 命令和 Python 客户端；其他平台只安装客户端。

```bash
pip install organetic-yuce
```

- `yuce` 与 `sbgk` 是同一个程序，命令相同：发布包中两者都有，`pip install` 安装的是 `yuce`；本文的示例使用 `yuce`。

- 从源码构建（需要当前稳定版 Rust 工具链）：

```bash
cargo build --workspace --release
cargo test --workspace --release
```

详细用法（MCP 接入、所有者工具、日志核验、签名与凭证）请参阅英文 [README](README.md)。

## 使用自己的文档

`--docs` 可直接指向一个存放 UTF-8 文本文件的目录（合同、制度、日志、代码等），不需要手写清单：

```bash
yuce audit-serve --docs ./contracts --run-id contracts-1 --wal contracts.wal \
  --subjects subjects.json --questions questions.json --listen 127.0.0.1:8787
```

隐藏文件（如 `.env`）、服务目录和链接会被跳过；读取和跳过的文件会列在 stderr 中。PDF 和 Word 需要先转换成文本。

**一个智能体，一行配置。** 在 MCP 客户端的配置中加入一项即可，例如 Claude Code 的 `.mcp.json`、Claude Desktop 或 Cursor。客户端会自行启动服务器，不需要另外运行任何程序，也不需要复制令牌：

```json
{"mcpServers": {"yuce": {"command": "yuce", "args": ["mcp", "--docs", "/path/to/my-docs",
                                                     "--ask", "这些文档关于退款说了什么？", "--about", "退款,退货"]}}}
```

- 日志保存在 `my-docs/.yuce/run.wal`，扫描会跳过这个隐藏目录。再次启动时继续同一次运行。
- 智能体得到阅读工具和所有者的只读工具，其中 `audit_withdraw_preview` 不写入日志，只显示一次撤回会让哪些内容失去依据。撤回、封存和关闭默认不开放，可用 `--owner-tools all` 开启。
- 过长的工具结果分段返回，用 `audit_more` 读取其余部分。每段最多 16000 个字符，按字符而不是字节计算，中文一段可达 48 KB。如果客户端保留的工具结果更短，请调低上限，例如 `--max-result-chars 8000`。
- 中文和日文的问题词之间没有空格，请用 `--about` 写明文档中使用的主题词。

**注意：** 日志会保存所读取文档的完整文本，拿到日志的人也就拿到了这些文本。内核与核验均可完全在本地运行，不调用外部模型；但请只把日志交给有权查看这些文档的人。

## 它不做什么

- **只核对字节和结构，不核对含义。** 内核确认引用确实出现在原文中、结论的依据仍然有效，但不判断结论是否准确理解了原文。
- **默认情况下，一条结论在 `based_on` 中列出的依据都是必需的。** 撤回其中任何一条，这条结论就失去依据；在 `r2r-audit-rules/5`（0.3.3）下，结论可以显式声明 `basis_rule: "any"`，此时只要仍有一条列出的备选依据有效，结论就继续保留。
- **内核只能看到已登记的依赖；** 未在 `based_on` 中写明的依赖，内核无从发现。
- **仅靠哈希链不能证明历史未被改写。** 要发现被整体重算的日志，或被截短为有效前缀的日志，需要一个保存在日志之外、可信的检查点，例如回执或签名检查点。
- **内核不会自己发现来源被撤回；** 撤回由所有者或外部系统发起。
- **MCP 桥只限制配置了的工具。** 请为每个智能体配置 `--allow-tools`、`--agent-id` 和独立的令牌。服务没有 TLS；监听非本机地址需要 `--allow-remote`。
- **撤回后的重新阅读和核对需要额外的模型调用，** 是智能体的额外工作。
- **规模有限。** 按 0.1 的测量，建议同时最多 8 个智能体、每次运行几千条记录；约 3,000 条记录的真实日志重新打开约需 2 秒。

## 测试结果

以下运行使用的是内核 0.1 至 0.2 版本；表中还没有 0.3 的模型运行。

同一组智能体分别在接入内核和不接入内核（原生 Temporal、原生 LangGraph）的条件下，阅读 MCP 规范五个版本中的 22 页，并经历两次来源撤回；答案由其他模型盲评。

**我们并不声称提升了回答质量。** 样本量很小，各组差异大多在统计误差范围内。内核增加的是**记录**，不是分数：每条被接受的引用都逐字节一致，每条结论都写明了依据，撤回影响了哪些结论，可以直接从这些链接中读出，而不必询问模型。

- 在 0.2 的对照运行中，同样四家厂商的四个读者，在 0.2 上各阶段正确率都是 98.9%，在 0.1.7 上为 86.5–88.8%；但每一侧只有一次运行。
- 在第二个语料（A2A 规范）上，开启补漏阅读的一侧按预注册规则表现更差：把已结束的事实说成仍然有效的次数更多。日志显示，内核为“哪些结论已过时”这一问题挑选记录的规则漏掉了更新日志中以 “removed”“renamed” 表述的变更；这一比较无法区分该缺陷与补漏阅读各自对差异的影响。0.2.1 已修正这条规则，但尚未用模型重新测量。

**代价：** 在 Haiku 上耗时是 2.3 到 2.5 倍，成本是 1.4 倍；在 DeepSeek 上耗时是 1.2 到 1.3 倍，成本是 1.5 到 1.6 倍。完整数据见 [BENCHMARKS.md](BENCHMARKS.md) 和 [LIMITATIONS.md](LIMITATIONS.md)。

## 名字：玉策 → 玉冊

项目最初名为 R2R，即 *Recipe to Receipt*（从“指令”到“回执”）。**YuCe** 取两个同音词 *yù cè*：

- **玉策**（指令）：内核每次交给智能体的一个有界任务，例如“阅读这份文档的这一段”。
- **玉冊**（回执）：被接受的提交按哈希链装订成册；每次提交都有回执，运行完成时会有一份写明状态根的最终回执。

将“玉策”读作“指令”、“玉冊”读作“回执”，是本项目自己的解释。

## 许可证

Apache License 2.0。Copyright 2026 Aset Uisin, OrganeticSphere (organetic.ai)。

YuCe™ 与 Organetic Sphere™ 是 Aset Uisin 的产品名称与商标。如 Apache 许可证 2.0 版第 6 条所述，除为说明作品来源以及复制 `NOTICE` 文件内容所必需的合理且惯常使用外，本许可证不授予使用这些名称的权利。

---

*本文由作者在 AI 协助下撰写和翻译；如有出入，以英文 README 为准。*
