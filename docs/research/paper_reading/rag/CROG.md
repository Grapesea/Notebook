# [EMNLP 2026] CROG: Coverage-aware Reasoning Optimization on Graphs for Multi-hop Question Answering

* 
* **更简洁的摘要**：提出覆盖感知图推理优化框架 CROG，将多跳问答的证据组织建模为带节点预算与连通性约束的子图覆盖最大化问题，结合问题分解与边际增益贪心选路，以更少证据单元实现互补且紧凑的高精度推理。

---

## 一、原先工作的 Problem

在多跳问答（Multi-hop QA）任务中，回答复杂问题往往需要整合分散于多篇文档中的互补证据，现有检索与图推理方案存在三方面核心瓶颈：

1. **传统 RAG 缺乏结构建模能力**：将文本切分为独立片段并按相关性排序检索，难以捕捉多跳推理所需的跨文档实体与语义关联结构。
2. **现有图推理方法的“独立路径排序”顽疾**：主流图推理框架（如 RoG、ToG、KGP、LightRAG、SentGraph）普遍采用“路径探索 + 证据组织”两阶段范式，但在第二阶段仍依据与查询的相关性对候选路径进行**独立排序（Independent Path Ranking）**。这种做法忽略了不同推理需求是否已被充分支持：一旦图遍历进入某个局部高相关语义区域，极易生成大量高度重叠的候选路径（如 Figure 1(a) 中的 $A \rightarrow B \rightarrow C$、$A \rightarrow B \rightarrow C \rightarrow D$ 与 $A \rightarrow B \rightarrow C \rightarrow E$），它们均会获得高分。在有限证据预算下，重复选取局部重叠路径会挤占其他推理子目标的证据空间，导致**证据冗余**与**推理覆盖不全（incomplete reasoning coverage）**。
3. **现有次模选择方法未适配图推理场景**：传统的次模优化或多样性重排方法（如 MMR、文档摘要中的次模目标）仅面向扁平文档或文本集合，未显式建模多跳问答中的“原子推理步骤覆盖”，也缺乏对图结构约束（节点预算与子图连通性）的联合考量。

> 🖼️ **[Figure 1: 独立路径排序与边际增益选择对比 — (a) 展示独立路径排序反复选取共享 $A \rightarrow B \rightarrow C$ 前缀的高度重叠路径；(b) 展示 CROG 基于推理目标 $T_1, T_2, T_3$ 的边际覆盖增益筛选互补路径]**

---

## 二、方法总览与框架分层

CROG 将图上多跳问答的证据组织重新形式化为**受约束证据子图优化问题（Constrained Evidence Subgraph Optimization）**：从上游图遍历（如基于语义锚点的 BFS 扩展）生成的候选路径集合 $\mathcal{P} = \{p_1, \dots, p_n\}$ 中，筛选出紧凑、互补且结构连贯的路径子集 $\mathcal{S} \subseteq \mathcal{P}$，再交由 LLM 生成最终答案.

> 🖼️ **[Figure 2: CROG 整体框架总览 — 左侧展示阶段 ① Reasoning Coverage Construction 与知识图谱候选路径提取，右侧展示阶段 ② Coverage-aware Reasoning Optimization 的覆盖强度矩阵、边际增益更新以及预算/连通性约束校验]**

整体框架由两个协同阶段构成（对应 Figure 2）：

```text
[ Multi-hop Query q ]
         │
         ├──▶ (1) Reasoning Coverage Construction (RCC)
         │          └─ LLM 分解为原子推理计划 Plan(q) = {r_1, ..., r_m} ──▶ 编码为推理目标向量 R = {u_1, ..., u_m}
         │
         ├──▶ [ Knowledge Graph G=(V,E) ] ──(Anchor 召回 + BFS 扩展)──▶ 候选路径集 P = {p_1, ..., p_n}
         │
         ▼
(2) Coverage-aware Reasoning Optimization (CRO)
         ├─ 计算路径-目标覆盖强度矩阵 s(p_i, u_j)
         ├─ 迭代贪心选路：在节点预算 B 与最大连通分量数 K 约束下，选取边际覆盖增益 Δ(p_i | S) 最大的路径
         └─ 动态更新已覆盖目标状态 c_j ──▶ 输出紧凑互补的证据子图 S ──▶ [ LLM 生成最终答案 ]
```

* **前端目标构建层（Reasoning Coverage Construction, RCC）**：将复杂多跳问题显式拆解为单跳原子推理目标，并构建候选路径对各推理目标的语义覆盖度量信号。
* **后端子图优化层（Coverage-aware Reasoning Optimization, CRO）**：基于边际覆盖增益（Marginal Coverage Gain）进行迭代贪心选路，结合节点预算与图连通性约束动态抑制冗余路径、聚合跨区域互补证据。

---

## 三、构建方法论

### 3.1 问题形式化与推理覆盖构建（RCC）

给定多跳问题 $q$、知识图谱 $G = (V, E)$（节点为实体、句子或段落等语义单元，边为语义或关系连接）以及上游遍历所得的候选路径集 $\mathcal{P} = \{p_1, \dots, p_n\}$，CROG 的证据子图优化问题形式化为：

$$\max_{\mathcal{S} \subseteq \mathcal{P}} \text{Coverage}(\mathcal{S})$$

$$\text{s.t.} \quad \left| \bigcup_{p \in \mathcal{S}} \text{nodes}(p) \right| \le B, \quad \text{Comp}(\mathcal{S}) \le K$$

其中，$\text{Coverage}(\mathcal{S})$ 度量已选路径集合的整体推理覆盖度；$B$ 为证据节点预算上限；$K$ 为诱导证据子图允许的最大连通分量数量；$\text{Comp}(\cdot)$ 计算诱导子图的连通分量数。

为提供显式的推理覆盖信号，RCC 通过结构化提示词（对应 Figure 6）引导 LLM 将问题 $q$ 分解为原子化的单跳推理计划，并辅以 `question_type` 与 `key_entities` 信息：

$$\text{Plan}(q) = \{r_j\}_{j=1}^{m}, \quad \mathcal{R} = \{u_1, \dots, u_m\}$$

其中，$r_j$ 为第 $j$ 个原子推理子目标，$u_j$ 为其稠密语义嵌入向量。对于任意候选路径 $p_i$ 与推理目标 $u_j$，覆盖强度函数定义为：

$$s(p_i, u_j) = \max_{v \in \text{Emb}(p_i)} \max(\cos(v, u_j), 0)$$

其中，$\text{Emb}(p_i)$ 表示路径 $p_i$ 中所有节点的嵌入集合，$\cos(\cdot, \cdot)$ 为余弦相似度。负相似度被截断为 $0$ 以避免无关路径引入负向干扰；取最大值意味着只要路径中至少存在一个节点强支持目标 $r_j$，即认为该路径覆盖了该推理步骤。

### 3.2 边际覆盖增益与结构约束贪心优化（CRO）

基于各路径对原子目标的覆盖强度，已选路径集合 $\mathcal{S}$ 的全局推理覆盖度定义为所有推理目标上最大覆盖强度的均值：

$$\text{Coverage}(\mathcal{S}) = \frac{1}{m} \sum_{j=1}^{m} \max_{p \in \mathcal{S}} s(p, u_j)$$

优化过程从空集 $\mathcal{S} = \emptyset$ 启动，实时维护每个推理目标 $r_j$ 当前的最佳覆盖状态 $c_j = \max_{p \in \mathcal{S}} s(p, u_j)$。候选路径 $p_i$ 的**边际覆盖增益（Marginal Coverage Gain）**定义为：

$$\Delta(p_i \mid \mathcal{S}) = \frac{1}{m} \sum_{j=1}^{m} \max(s(p_i, u_j) - c_j, 0)$$

如 Figure 2 右上角示例所示：当路径 $P_1$ 已高分覆盖目标 $R_1$（$0.92$）后，同样高分覆盖 $R_1$ 的重叠路径 $P_3$（$0.86$）所带来的边际增益降为 $0.00$ 而被自动抑制，而能够补充未覆盖目标 $R_2$ 的互补路径 $P_2$ 则因高边际增益（$+0.74$）被优先选中。

记当前已选证据节点集合为 $\mathcal{E} = \bigcup_{p \in \mathcal{S}} \text{nodes}(p)$。在每轮迭代中（Algorithm 1），CROG 仅评估同时满足以下两项结构约束的候选路径 $p_i \in \mathcal{P} \setminus \mathcal{S}$：

1. **节点预算约束**：$|\mathcal{E} \cup \text{nodes}(p_i)| \le B$，保证证据子图的紧凑性；
2. **连通性约束**：加入 $p_i$ 后的诱导证据子图连通分量数 $\text{Comp}(\mathcal{E} \cup \text{nodes}(p_i), G) \le K$，促进跨跳证据的结构连贯性。

算法每轮贪心选取可行路径中 $\Delta(p_i \mid \mathcal{S})$ 最大者加入 $\mathcal{S}$ 并更新 $c_j$，直至无可行路径。工程实现上采用 **Union-Find（并查集）** 增量维护连通分量，单次更新均摊复杂度为 $\mathcal{O}(\alpha(|V|))$（$\alpha(\cdot)$ 为反阿克曼函数）。设候选路径数为 $n$、平均路径长度为 $\bar{l}$、推理目标数为 $m$，预计算阶段复杂度为 $\mathcal{O}(n \cdot \bar{l} \cdot m)$，贪心优化阶段为 $\mathcal{O}(n^2 \cdot m)$，整体复杂度为 $\mathcal{O}(n \cdot \bar{l} \cdot m + n^2 \cdot m)$。

### 3.3 理论分析与近似保障

* **NP-Hard 性质**：将经典 Maximum Coverage 问题多项式规约至 CROG-Decision（每个集合映射为单节点路径，宇宙元素映射为推理目标，二值化覆盖得分并设连通性约束为非紧），证明该受约束证据子图优化问题为 **NP-hard**（决策版本为 NP-complete）。
* **单调次模性与近似比**：记 $f_j(\mathcal{S}) = \max_{p \in \mathcal{S}} s(p, u_j)$，易证其满足单调性与收益递减性质（即对任意 $\mathcal{A} \subseteq \mathcal{B}$，有 $f_j(\mathcal{A} \cup \{p\}) - f_j(\mathcal{A}) \ge f_j(\mathcal{B} \cup \{p\}) - f_j(\mathcal{B})$）。作为次模函数的非负加权和，全局目标 $\text{Coverage}(\mathcal{S})$ 为**单调次模函数（Monotone Submodular）**。在连通性约束非紧的基数约束情形下，贪心策略具备经典 $(1 - 1/e)$ 理论近似比保障；在小规模实例上的穷举最优解对比实证显示，贪心解平均近似比超过 $0.99$。

---

## 四、架构优势

1. **高精度与低证据开销兼得**：通过边际覆盖增益动态过滤局部重叠路径，在显著提升多跳问答准确率的同时，平均仅使用 $2.62$ 个证据单元（稠密检索设置下），低于 SentGraph（$2.70$）及各类段落级检索基线（$2.88$–$5.00$）。
2. **对检索器与基座 LLM 高度正交与泛化**：无论底层采用稠密检索（BGE-large-en-v1.5）还是稀疏词法检索（BM25），亦或将基座 LLM 从 7B 扩展至 32B，CROG 均持续稳定领先最强基线，表明显式的覆盖感知证据组织无法单纯靠扩大模型参数规模替代。
3. **近似最优且超参鲁棒的轻量化求解**：借助次模贪心策略与并查集维护，在多项式时间内即可逼近全局穷举最优解（最坏近似比仍 $> 0.93$），且在连通分量上限 $K \ge 2$ 及预算 $B \in [3, 5]$ 区间内性能高度稳定，不依赖精细调参。

---

## 五、Experiments & SOTA Comparison

### 实验配置

* **基准数据集**：HotpotQA、2WikiMultiHopQA (2Wiki)、MuSiQue、MultiHopRAG。
* **对比基线**：Retrieval Only（Passage / Sentence）、RankLlama、SetR 系列（SetR-SelectionOnly / SetR-CoT / SetR-CoT & IRI）、LightRAG、KGP、SentGraph。
* **图结构与核心超参**：构建句子级文档图（节点为句子，边为语义或篇章关系）；采用 BGE-large-en-v1.5（稠密）与 BM25（词法）召回 $20$ 个语义锚点节点，经 BFS 扩展（深度 $5$，每锚点最多 $20$ 条候选路径）生成候选路径集；默认节点预算 $B = 4$，连通分量上限 $K = 2$。
* **基座模型与评测设置**：默认基座为 Llama-3.1-8B-Instruct，规模泛化实验涵盖 Qwen2.5-7B-Instruct、Qwen2.5-14B-Instruct 与 Qwen2.5-32B-Instruct；采用温度 $0.0$ 的贪心解码，在 $3$ 组随机种子（$42, 123, 456$）下取均值；HotpotQA、2Wiki、MuSiQue 报告 EM(%) 与 F1(%)，MultiHopRAG 报告 Accuracy(%)。
* **硬件环境**：Linux 服务器（Intel Xeon CPU、512 GB RAM、8 × NVIDIA GeForce RTX 4090 24 GB）。

### Comparison 概要

* **稠密检索主实验（Table 1, BGE-large-en-v1.5）**：CROG 在全部四个基准的所有指标上均取得最优，且平均证据单元数最低（$2.62$）。相较最强句子图基线 SentGraph，HotpotQA EM/F1 从 $48.80 / 62.92$ 提升至 $52.60 / 65.49$；2Wiki EM/F1 从 $42.00 / 52.26$ 提升至 $47.53 / 57.00$；MuSiQue EM/F1 从 $26.80 / 40.36$ 提升至 $30.80 / 43.33$；MultiHopRAG Accuracy 从 $65.60$ 提升至 $67.40$。
* **词法检索鲁棒性（Table 2, BM25）**：在较弱的 BM25 检索条件下依然全面领先，相较 SentGraph，2Wiki EM/F1 由 $32.20 / 39.48$ 提升至 $39.80 / 47.32$，MuSiQue EM/F1 由 $16.00 / 26.83$ 提升至 $20.80 / 33.04$。
* **基座 LLM 规模扩展性（Figure 3）**：在 7B、8B、14B、32B 四个模型规模上，CROG 的 EM 与 F1 曲线在三个数据集上均稳定位于 SentGraph 上方。

> 🖼️ **[Figure 3: 不同规模基座 LLM（7B/8B/14B/32B）上的 EM 与 F1 性能对比 — 实线 CROG 在全部数据集与模型规模上均稳定优于虚线 SentGraph]**

* **核心组件消融与约束敏感性（Table 3, Figure 4 & 5）**：
    * 移除 RCC 导致 2Wiki EM/F1 从 $47.53 / 57.00$ 降至 $41.80 / 52.03$；进一步移除 CRO 后全数据集继续下滑（如 MuSiQue EM 降至 $25.60$，HotpotQA F1 降至 $61.52$）。
    * 预算 $B$ 从 $1$ 增至 $3$ 带来大幅收益（如 HotpotQA EM 由 $39.80$ 升至 $51.80$），在 $B \in [3, 5]$ 后趋于平稳。
    * 连通性约束过严（$K=1$）会限制跨跳互补证据组合导致性能下降，放宽至 $K \ge 2$ 后表现稳定。

> 🖼️ **[Figure 4 & Figure 5: 证据节点预算 $B$（1–6）与连通分量上限 $K$（1–4）对三个数据集 EM/F1 的敏感性曲线]**

* **贪心策略 vs 穷举最优搜索（Table 4）**：从四个数据集随机采样 $400$ 个候选路径数 $\le 20$ 的实例与穷举最优解对比，CROG-Greedy 的平均近似比分别为 $1.0000$（HotpotQA）、$0.9992$（2Wiki）、$0.9984$（MuSiQue）与 $0.9977$（MultiHopRAG），最低近似比均高于 $0.93$。

---

## 六、Limitations & Future Work

* **依赖上游候选路径的召回上限**：CROG 仅在既定的候选路径集合内执行证据组织，若关键支撑证据未被上游图构建与检索过程召回，后续覆盖优化无法将其补回。未来需进一步提升上游候选证据的召回率与图谱质量。
* **语义覆盖无法完全保证逻辑正确性**：当前基于节点与目标的余弦相似度计算覆盖度，虽提供了显式推理指引，但语义相似不等同于严格的逻辑推导正确性。未来拟将逻辑感知验证（logic-aware verification）融入覆盖优化过程。
* **多语言与垂直领域泛化尚未探索**：现有实验仅覆盖英文通用领域基准，未来将扩展至多语言以及专业垂直领域的知识密集型多跳推理任务。

---

## 七、Case Study

### 1. 成功案例：多约束互补证据聚合（Appendix G.1）

* **问题**：*"What screenwriter with credits for 'Evolution' co-wrote a film starring Nicolas Cage and Téa Leoni?"*
* **标准答案 / 预测答案**：`David Weissman` / `David Weissman`
* **推理过程**：RCC 将问题分解为关联作品与核验编剧身份等原子目标。CROG 通过边际覆盖增益依次选取两条互补路径：
    * **Path 1**：*"David Weissman: His film credits include The Family Man (2000), Evolution (2001), and When in Rome (2010)."*（建立人物与 *Evolution* 及 Nicolas Cage 主演电影 *The Family Man* 的关联）
    * **Path 2**：*"David Weissman: David Weissman is a screenwriter and director."*（显式验证目标职业为编剧）

### 2. 失败案例：答案生成阶段消歧错误（Appendix G.2）

* **问题**：*"What government position was held by the woman who portrayed Corliss Archer in the film Kiss and Tell?"*
* **标准答案 / 预测答案**：`Chief of Protocol` / `United States ambassador to Ghana and to Czechoslovakia`
* **失败归因**：CROG 已成功召回覆盖全部推理目标的精确证据——Path 1 定位演员为 Shirley Temple，Path 2 原文同时包含两个政府职务（*"...named United States ambassador to Ghana and to Czechoslovakia and also served as Chief of Protocol of the United States."*）。该错误并非源于证据检索缺失，而是同一证据句中存在多个候选答案时，LLM 在最终答案生成阶段未能精准消歧。