# [arXiv 2026] GraphDancer: Training LLMs to Explore and Reason over Graphs via Curriculum Reinforcement Learning

> - **论文地址**: [arXiv:2602.02518v3](https://www.google.com/search?q=https://arxiv.org/abs/2602.02518v3)（2026 年 10 月 25 日）
> - **研究机构**: Texas A&M University, University of Waterloo, Lambda, University of Georgia
> - **核心领域**: Agentic GraphRAG · Graph Reasoning & Multi-hop Traversal · Curriculum RL
> - **更简洁的摘要**: 提出一种结合图感知课程学习与 PPO 强化学习的框架 GRAPHDANCER，通过按图操作结构难度从易到难调度并保留基础操作练习，使中等规模 LLM 学会在异构图上交替推理与函数调用，并强泛化至未见领域。   

## 原先工作的 Problem

当外部知识以异构图（heterogeneous graphs，如学术网络、电商目录）形式组织时，现有 LLM 增强方案面临三重顽疾：

1. **关系语义混淆（Retrieval 局限）**：异构图包含多种节点与边类型（例如 `[USER] purchased [PRODUCT]` 与 `[USER] viewed [PRODUCT]`），仅依赖文本语义相似度的标准 RAG 极易混淆关系类型，必须通过精确的 schema-defined function calls 访问目标关系
2. **多跳证据聚合困难（单轮检索瓶颈）**：复杂图问答往往涉及跨多跳连接的约束组合与候选聚合，单轮检索无法一次性获取全部信息，需要模型根据中间图观测动态决定下一步操作
3. **现有图智能体难以内化且跨领域泛化差**：
    - **Prompting 方法**（如 Graph-CoT、Graph Counselor）高度依赖基座模型原有能力，无法真正让模型内化图交互协议与组合推理技能
    - **SFT 方法**依赖大量人工或合成的交互轨迹示范，难以迁移到包含新节点/边类型或新任务模板的未见领域（unseen domains）
    - **常规 RL（Vanilla PPO）的冷启动困境**：对于中等规模开源 LLM（如 3B/14B），直接在复杂图问题上进行均匀采样训练会因初期表现极差而面临稀疏奖励（sparse correctness feedback），且容易出现大量交互协议错误

## 方法总览与框架分层

GRAPHDANCER 将异构图问答建模为情景马尔可夫决策过程（episodic MDP），将图谱视为环境、图函数调用视为动作，通过 **图感知课程强化学习（Graph-Aware Curriculum RL）** 端到端训练策略模型 $\pi_\theta$.

> 🖼️ **[Figure 1: GRAPHDANCER 框架总览 — 展示 (a) 图感知课程采样器、(b) 四类可执行图函数、(c) 多轮图交互循环 与 (d) 基于结果和格式奖励的 PPO 更新闭环]**

整体框架由四个协同模块构成（对应 Figure 1）：

Plaintext

```
[ (a) Graph-Aware Curriculum ] ──(按结构难度动态采样问题 x)──▶ [ Policy LLM π_θ ]
                                                                   │
         ┌────────────── (d) Outcome & Format Reward PPO ◀─────────┤ (生成 <answer> 或达上限)
         │                    (Masked GAE + Critic)                ▼
         │                                            [ (c) Multi-Round Interaction ]
         └──────────────────(策略更新)────────────────  <think> ──▶ <graph> 调用 (b) 图函数
                                                           ▲               │
                                                           └── <information> 观测返回
```

- **前端调度层（Graph-Aware Curriculum）**：依据回答问题所需的图操作复杂度将训练题划分为 Easy / Medium / Hard 三级，使用偏置混合采样器（biased-mixture sampler）动态控制训练分布。

- **交互执行层（Multi-Round Graph Interaction）**：策略模型在每轮交替输出推理块与单一图函数调用，环境在异构图上执行并返回结构化观测，循环直至输出最终答案或触及交互上限。

- **策略优化层（Outcome-Reward PPO Update）**：在完整交互轨迹上计算规则化的正确性与格式奖励，利用掩码 GAE（masked GAE）屏蔽环境观测 token，仅在模型生成的 token 上更新 Actor 与 Critic。

    

## 构建方法论

### 3.1 多轮图交互协议与函数集

在异构文本属性图 $G=(\mathcal{V}, \mathcal{E})$ 中，第 $j$ 轮交互的策略决策与环境执行形式化为：   

$$a_j \sim \pi_\theta(\cdot \mid x, S, a_{<j}, o_{<j}), \quad o_j = \text{Exec}_G(a_j)$$

其中 $x$ 为输入问题，$S$ 为图谱 schema，$a_{<j}$ 与 $o_{<j}$ 分别为历史动作与环境观测，动作 $a_j$ 包含自由文本推理及一次图函数调用（或最终答案）。   

交互轨迹严格采用结构化标签交替组织，并配备 4 个跨领域通用的图原语函数（对应 Figure 1b & 1c）：

- **标签协议**：推理块 `<think>...</think>`、动作块 `<graph>...</graph>`（每步仅限单次函数调用）、环境注入的观测块 `<information>...</information>`，以及最终输出块 `<answer>...</answer>`。   
- **图函数接口**：
    - `RetrieveNode[keyword]`：将文本查询解析为对应的节点 ID；
    - `NodeFeature[Node, feature]`：获取指定节点的文本属性字段（如 `title`、`price`）；
    - `NeighbourCheck[Node, neighbor_type]`：按指定关系类型返回邻居节点 ID 列表；
    - `NodeDegree[Node, neighbor_type]`：返回指定关系类型下的邻居数量。   

### 3.2 图操作结构难度分级与图感知课程采样

单纯的跳数（hop count）无法准确刻画图推理的真实难度（例如统计作者论文数仅需单次 `NodeDegree` 即可完成）。GRAPHDANCER 借鉴数据库查询逻辑，定义了三层递进的图操作难度等级 $c \in \{0, 1, 2\}$，并取问题所需操作集合 $O(x)$ 中的最高难度作为该题的结构难度 $d(x) = \max_{o \in O(x)} c(o)$：   

| **难度等级**       | **对应图操作类别**                             | **类似数据库操作** | **示例问题**                                                 |
| ------------------ | ---------------------------------------------- | ------------------ | ------------------------------------------------------------ |
| **Easy ($c=0$)**   | Single-anchor access（单锚点属性/邻居/度查询） | Lookup             | *"Who are the authors of the ResNet paper?"*                 |
| **Medium ($c=1$)** | Composition（多锚点或多约束组合）              | Join               | *"Who wrote both ResNet and MAE?"*                           |
| **Hard ($c=2$)**   | Set-level selection（候选集聚合、比较或排序）  | Aggregation        | *"At which venue did Kaiming He and Ross Girshick collaborate most often?"* |

由于复杂问题仍高度依赖基础的单锚点检索与关系跳转，若完全放弃简单题会导致基础图访问能力退化。为此，第 $t$ 步更新（训练进度 $u_t = t/(T-1)$）采用 **Biased-Mixture Sampler**，将向高难度移动的高斯分布 $g_t(k)$ 与固定覆盖先验 $q(k)$ 线性混合：   

$$g_t(k) = \frac{\exp\left[-(k - \mu_t)^2 / (2\sigma^2)\right]}{\sum_{k'=0}^{K-1} \exp\left[-(k' - \mu_t)^2 / (2\sigma^2)\right]}, \quad p_t(k) = (1 - \eta_t) g_t(k) + \eta_t q(k)$$

- $\mu_t = \mu(u_t) = 2u_t^3$ 为单调递增的调速函数（kernel 宽度 $\sigma = 0.75$），将采样重心由 Easy ($0$) 平滑推移至 Hard ($K-1=2$)。
- $q = (0.34, 0.33, 0.33)$ 为覆盖先验，$\eta_t = 0.2 + 0.6 u_t \in [0, 1]$ 随训练递增，确保每个难度层级始终保有不低于 $\eta_t q(k)$ 的期望采样下界，在进阶高难任务的同时持续巩固基础图操作。
- 

### 3.3 规则奖励设计与掩码 PPO 优化

对于完整交互轨迹 $\tau = \text{Env}(x, G, z)$（其中 $z$ 仅为策略生成的 token 拼接），采用基于规则的终端奖励函数：   

$$R(\tau) = \alpha_C C + \alpha_F F + \alpha_H H(1 - C)(1 - F)$$

- **变量含义**：$C \in \{0, 1\}$ 表示归一化后的最终答案是否与标准答案精确匹配；$F \in \{0, 1\}$ 表示轨迹中所有标签块的顺序与闭合是否完全合规；$H \in \{0, 1\}$ 表示是否至少能提取出一个答案块。
- **权重约束**：设定 $(\alpha_C, \alpha_F, \alpha_H) = (0.8, 0.2, 0.1)$，满足 $\alpha_C + \alpha_F = 1$ 且 $\alpha_C > \alpha_F > \alpha_H > 0$，保证任何正确答案得分高于错误答案，同时在答案与格式均失败时为可提取答案提供微弱引导信号。
- 

在优化阶段，使用带 Critic 网络 $V_\phi$ 的 PPO 算法与 GAE（$\gamma=\lambda=1$）将终端奖励反传至轨迹各位置，且 **完全屏蔽 `<information>` 观测 token（不计入策略与价值损失，仅保留在注意力上下文中）**，配合 Dual-Clip 机制与熵正则（关闭 Reference KL 惩罚）完成策略更新。   

## 四、架构优势

1. **强跨领域与未见 Schema 迁移能力**：仅在 ACADEMIC 与 BIOMEDICAL 两个领域训练，即可将学到的图探索与多跳推理策略直接迁移至未见的 E-COMMERCE、LITERATURE、LEGAL 图谱及未见 OOD 题型。
2. **协议执行可靠性大幅提升**：图感知课程学习显著抑制了多轮工具调用中的格式违规与死循环现象。在 834 道测试题上，3B 模型的无效协议（invalid-protocol）错误数从 Graph-CoT 的 229 次、Vanilla PPO 的 179 次骤降至 46 次，14B 模型从 160 次降至 59 次。
3. **证据检索与证据利用双维度增强**：不仅提升了工具观测中命中正确答案证据的比例（Evidence Hit, EH），更显著提高了命中证据后的精确回答率 $P(\text{EM} \mid \text{EH})$（3B 达 70.11%，14B 达 74.67%），证明收益超越了单纯的格式合规。
4. **中等规模模型实现越级表现**：通过课程 RL 化解冷启动稀疏奖励问题，14B 开源模型在未见领域的平均表现超越了由闭源模型 GPT-4.1-mini 和 GPT-5-nano 驱动的图智能体基线。
5. 

## 五、Experiments & SOTA Comparison

### 实验配置

- **数据集与划分（GRBench）**：
    - **域内数据（ACADEMIC + BIOMEDICAL）**：共 1,070 题，按 70:10:20 划分为 Train (749) / Val (107) / In-domain Test (214)，按图谱配额与问题模板分层采样。
    - **未见领域测试集**：E-COMMERCE (200)、LITERATURE (240)、LEGAL (180)，共计 620 题（其中包含 70 道训练期未见的 OOD 题型，如基于阅读历史推荐书籍），总测试集规模为 834 题。
- **基座模型与训练超参**：采用 **Qwen2.5-3B-Instruct** 和 **Qwen3-14B**；训练预算为 200 次 PPO 更新，每批 128 条轨迹（每题 1 次 rollout，1 epoch）；Actor / Critic 学习率分别为 $10^{-6}$ 和 $10^{-5}$；单轮生成上限 500 tokens，单次观测上限 1,024 tokens，最多允许 10 轮工具交互 + 1 轮禁用工具的最终生成；采样参数为 temperature=0.7、top-p=0.8、top-k=20。
- **评估指标**：ROUGE-L（R-L，%）与基于 LLM Judge 的 GPTScore（GS，%），AVG 为四个评测场景（In-domain 及三个未见域）的等权均值。
- 

### Comparison 概要

> 🖼️ **[Figure 2: Qwen2.5-3B-Instruct 与 Qwen3-14B 基座上 Graph-CoT、Graph Counselor 与 GRAPHDANCER 的平均 R-L 和 GS 对比柱状图]**

- **主实验 SOTA 对比（Table 2 & Figure 2）**：
    - 在同基座对比中，GRAPHDANCER 在 3B 和 14B 规模下的所有四个评测域均全面领先 Graph-CoT 与 Graph Counselor。
    - **Qwen3-14B** 的 GRAPHDANCER 取得 **55.96% AVG R-L** 与 **58.64% AVG GS**，不仅大幅超越同基座 Graph-CoT（48.54% / 52.71%）与 Graph Counselor（40.72% / 45.40%），也在平均指标上超过最强闭源基线 **Graph-CoT (GPT-5-nano)**（54.86% R-L / 56.97% GS）以及所有 GPT-4.1-mini、GPT-3.5-turbo 与单轮 RAG（TextRAG / GraphRAG）基线。
    - **Qwen2.5-3B-Instruct** 的 GRAPHDANCER 取得 **45.02% AVG R-L** 与 **48.59% AVG GS**，超越了基于 GPT-3.5-turbo 与 GPT-4.1-mini 的全部图智能体基线。
    - 
- **课程采样消融对比（Table 3，3B 基座）**：
    - GRAPHDANCER（45.02% AVG R-L）在全部四个评测域均高于均匀采样的 **Vanilla PPO**（42.07%），且优于所有单变量消融方案：**Pure E2H**（移除混合先验 $\eta_t=0$，42.34%）、**Fast Pacing**（加速推进，41.66%）、**Hard-to-Easy**（逆序，40.45%）与 **Static Mixture**（静态混合，37.85%）。
    - 
- **错误类型与轨迹分析（Figure 4 & Table 6）**：

> 🖼️ **[Figure 4: 全部 834 道测试题的结果构成堆叠柱状图 — 对比 Correct、Unfinished at limit、Invalid protocol 与 Other wrong 占比]**

- 相比训练前的 Graph-CoT 和均匀采样的 Vanilla PPO，GRAPHDANCER 在 3B 与 14B 上均显著提升了严格精确匹配率（Strict EM：3B 达 40.0%，14B 达 51.1%）并大幅压缩了 Invalid protocol 占比（3B 降至 5.5%，14B 降至 7.1%）。
- 

## 六、Limitations & Future Work

- **难度标注与调速机制较为粗糙**：当前基于模板线索的难度标签属于粗粒度估计，且课程进度遵循预定义公式；未来可探索更细粒度的难度评估方法，以及根据各难度层级实时学习进展动态调整的自适应调速策略。
- **泛化边界与鲁棒性待拓展**：仍需进一步探究模型对课程超参数、schema 描述方式及上下文示例的敏感度，并将评测扩展至更多样的图工具接口与包含更高噪声的观测环境。
- **奖励信号粒度**：当前仅依赖终局答案与格式奖励，未来可引入针对中间证据利用情况的细粒度奖励以提供更精准的训练反馈。
- **安全与伦理考量**：将 LLM 接入真实图谱 API 存在暴露敏感关系/用户数据及遭受节点文本 Prompt Injection 攻击的风险，实际部署需配合鉴权、最小权限控制、审计与脱敏机制；此外，生物医学与法律领域实验仅限公开 benchmark，不构成临床或法律决策支持。

## 七、Case Study

在未见领域 **E-COMMERCE** 的一道 Hard 题（需走通 `Anchor Item → Neighbor Item → Price` 路径）中，展示了相同 3B 基座下 Vanilla PPO 与 GRAPHDANCER 的典型行为差异：   

> 🖼️ **[Figure 3: E-COMMERCE 未见领域案例对比 — 展示 Vanilla PPO (3B) 直接使用商品名称调用 NeighbourCheck 导致失败，而 GRAPHDANCER (3B) 准确串联三步图函数获取正确答案 44.99]**

- **问题**：*"What is the usual price of the items often purchased together with Mugen Power 2750mAh Extended Battery for Samsung Galaxy S4 I9500 / I9505?"*   
- **Vanilla PPO (3B) 失败轨迹（1 次调用）**：未先解析节点 ID，直接将完整商品名称传入 `NeighbourCheck[Mugen Power..., bought_together_item]`，环境返回节点或关系不存在，模型随即误判图谱缺少该关系并输出 `"Not possible to determine"`。   
- **GRAPHDANCER (3B) 成功轨迹（3 次调用）**：
    1. 先调用 `RetrieveNode[Mugen Power 2750mAh...]` 定位锚点节点 ID `B00CXOD6BQ`；
    2. 再调用 `NeighbourCheck[B00CXOD6BQ, bought_together_item]` 查得共同购买商品节点 `['B00BW0XZO0']`；
    3. 最后调用 `NodeFeature[B00BW0XZO0, price]` 获取价格属性并准确输出最终答案 `44.99`。   