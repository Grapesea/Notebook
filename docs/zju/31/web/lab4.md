<center>
  <font face="黑体" size = 7>
    《计算机网络》实验报告
  </font>
</center> 
<center><font face="黑体" size = 4>
    姓名：查沣翊
  </font>
</center> 
<center><font face="黑体" size = 4>
    学院：竺可桢学院
  </font> 
</center> 
<center><font face="黑体" size = 4>
    系：混合班
  </font> 
</center> 
<center><font face="黑体" size = 4>
    专业：计算机科学与技术
  </font>
</center> 
<center><font face="黑体" size = 4>
    学号：3240104505
  </font>
</center> 
<center><font face="黑体" size = 4>
    指导教师：韩劲松
  </font>
</center>









<center><font face="黑体" size = 5>
    报告日期: 2026 年 11 月 4 日
  </font>
</center> 


<div STYLE="page-break-after: always;"></div>

# Lab4 TCP Receiver and Sender

## 实验目的

- 学习掌握TCP的工作原理
- 学习掌握流重组器的工作原理
- 学习掌握TCP receiver和TCP sender的相关知识

## 实验内容

- 实现流重组器，一个将字节流的字串或小段按照正确顺序来拼接回连续字节流的模块。
- 实现TCPReceiver。
    - 接收TCPsegment；
    - 重新组装字节流；
    - 确定应该发回发送者的信号，以进行数据确认和流量控制。
- 实现TCPSender：
    - 将ByteStream中的数据以TCP报文形式持续发送给接收者；
    - 处理TCPReceiver传入的ackno和window size，以追踪接收者当前的接收状态，以及检测丢包的情况；
    - 若经过一个超时时间仍然没有接收到TCPReceiver发送的ack包，则重传。
    - 发送一个空段


## 主要仪器设备

- 联网的PC机
- Linux虚拟机

## 操作方法与实验步骤

### 流重组器和索引处理

首先阅读了一遍 `libsponge/stream_reassembler.cc` 和 `libsponge/stream_reassembler.hh`，开始实现下面的功能：

```c++
WrappingInt32 wrap(uint64_t n, WrappingInt32 isn);
// 根据绝对序列号 n 和初始序列号 isn，计算对应的 32 位循环序列号

uint64_t unwrap(WrappingInt32 n, WrappingInt32 isn, uint64_t checkpoint);
// 根据 32 位循环序列号 n、初始序列号 isn 和参考绝对序列号 checkpoint，
// 计算最接近 checkpoint 的绝对序列号
```

`wrap(n, isn)` 的功能是把一个 64 位绝对序号 n 转成相对于 isn 的 32 位循环序号：

$$
\text{wrap}(n, isn) = (isn + n) \mod 2^{32}
$$

所以只需要：

```c++
WrappingInt32 wrap(uint64_t n, WrappingInt32 isn) {
    return WrappingInt32{isn.raw_value() + static_cast<uint32_t>(n)};
}
```

`unwrap` 这个函数需要一点改变，首先定义一个找出最接近值的函数：

```c++
uint64_t the_nearest(uint64_t c0, uint64_t c1, uint64_t c2, uint64_t checkpoint) {
    const auto distance = [checkpoint](uint64_t candidate) {
        return candidate > checkpoint ? candidate - checkpoint : checkpoint - candidate;
    }; // 用一个lambda函数来优化这个问题

    uint64_t nearest = c0;
    uint64_t nearest_distance = distance(c0);

    if (distance(c1) < nearest_distance) {
        nearest = c1;
        nearest_distance = distance(c1);
    }

    if (distance(c2) < nearest_distance) {
        nearest = c2;
    }

    return nearest;
}

```

把数值还原回去的低32位计算方法是：

$$
\text{remain} = n.\text{raw\_value} - isn.\text{raw\_value}
$$

然后取出 checkpoint 的高32位作为运算基础：

$$
\text{base} = \text{checkpoint} - \text{checkpoint} \% 2^{32}
$$

那么最接近 checkpoint 的结果只能是这三者之一：$\{ \text{base} + \text{remain} - 2^{32}, \text{base} + \text{remain}, \text{base} + \text{remain} + 2^{32} \}$.

代码上如此完成：

```c++
uint64_t unwrap(WrappingInt32 n, WrappingInt32 isn, uint64_t checkpoint) {
    uint32_t remain = n.raw_value() - isn.raw_value();
    const uint64_t div  = 1ULL << 32;
    const uint64_t base = checkpoint - checkpoint % div;

    const uint64_t c0 = base + remain;
    const uint64_t c1 = (c0 + div > UINT64_MAX) ? c0 : (c0 + div);
    const uint64_t c2 = c0 >= div ? c0 - div : c0;

    return the_nearest(c0, c1, c2, checkpoint);
}
```

通过结算：

<center><img src="./figures/lab4/0.png" alt="0" style="zoom:40%;" /></center>



### TCP Receiver & Sender

emm，看注释其实能写个八九不离十了：

这个函数需要在 `TCPReceiver` 里面添加一个 `private` 成员：

```cpp
std::optional<WrappingInt32> _isn{};
```

然后才能实现：

```cpp
void TCPReceiver::segment_received(const TCPSegment &seg) {
    if (!_isn.has_value()) {
        if (!seg.header().syn)
            return;
        _isn = seg.header().seqno;
    }
    auto checkpoint = 1 + stream_out().bytes_written();
    auto absolute_seqno = unwrap(seg.header().seqno, _isn.value(), checkpoint);

    const uint64_t stream_index = absolute_seqno - 1 + (seg.header().syn ? 1 : 0);
    _reassembler.push_substring(seg.payload().copy(), stream_index, seg.header().fin);
}
```

这两个没什么好说的，注释的自然语言基本等于代码了：

```cpp
optional<WrappingInt32> TCPReceiver::ackno() const {
    if (!_isn.has_value()) {
        return nullopt;
    }

    uint64_t absolute_ackno = 1 + stream_out().bytes_written();
    if (stream_out().input_ended()) { // 唯一一个问题是，FIN 已按序到达不用刻画
        ++absolute_ackno;
    }

    return wrap(absolute_ackno, _isn.value());
}

size_t TCPReceiver::window_size() const {
    return _capacity - stream_out().buffer_size();
}
```

下面的 sender 比较痛苦了，首先是 `fill_window` 不知所云，最后还是AI做出来的. 其他函数稍微容易一点，但也比较耗时间，计网的细节实在是太多了，过程过于复杂.

通过结算：

<center><img src="./figures/lab4/1.png" alt="0" style="zoom:40%;" /></center>



## <span id='result'> 实验结果与分析 </span>

### 实验结果

- 运行 ctest -R wrap 命令的测试结果展示

- 运行 make check_lab2 命令的测试结果展示

    上面展示过了，此处略.

### 思考题

-  通过代码，请描述TCPSender是如何发送出一个segment的？

    `fill_window()` 根据接收方通告窗口和 `bytes_in_flight()` 计算剩余可发送空间。若有空间，则优先发送尚未发送的 SYN；随后从 `stream_in()` 中读取不超过 1000 字节的数据，并根据当前绝对序号设置 `seqno`. 如果输入流已经结束且窗口仍有余量，则同时设置 FIN。报文段构造完成后，Sender 将其保存到未确认队列，更新 `_next_seqno` 和 `_bytes_in_flight`，放入 `segments_out()`，由 `TCPConnection` 补充 ACK 号、窗口等字段后交给网络层。若发送前没有正在运行的计时器，则同时启动重传计时器.

* 请用自己的理解描述一下TCPSender超时重传的整个流程。

    每次调用 `tick(ms_since_last_tick)` 时，Sender 累加重传计时器的经过时间。当累计时间达到当前 RTO 且存在未确认报文段时，将队首最早的未确认段放入 `segments_out()` 进行重传，并将计时器清零重新计时。若远端窗口非零，连续重传次数加一，RTO 加倍；若远端窗口为零，则不增加重传次数，也不进行指数退避。收到确认新数据的有效 ACK 后，Sender 删除已被完整确认的报文段，重置连续重传次数，并恢复初始 RTO；若仍有未确认数据则重启计时器，否则停止计时器。

* 请描述一下你为了重传未被确认的段建立的数据结构？为什么？

    未确认报文段的数据结构采用 std::queue 保存未确认报文段，每个元素同时记录 64 位绝对起始序号和完整的 TCPSegment：

    ```cpp
    struct OutstandingSegment {
        uint64_t absolute_seqno;
        TCPSegment segment;
    };
    ```

    使用队列是因为 TCP ACK 是累积确认，队首对应最早发送、最需要重传的数据。保存完整报文段可以保证 SYN、FIN、payload 和 seqno 都能原样重传；保存绝对序号则可以避免 32 位序号回绕导致 ACK 判断错误。另外使用 _bytes_in_flight 单独维护尚未确认的序列号空间长度，避免每次遍历队列。

* 请思考为什么TCPSender实现中有一个发送空段的方法，能描述一下你是怎么理解的吗？`send_empty_segment()` 用于发送不带 payload、SYN 和 FIN 的纯控制报文段。这类报文不占用序列号空间，因此不加入未确认队列，也不启动重传计时器。`fill_window()` 只负责发送会推进发送序号的数据流，而纯 ACK、keep-alive 等控制报文由 `send_empty_segment()` 生成。它只设置当前 seqno，随后由 TCPConnection 补充确认号和窗口字段后发送。


## 讨论、心得

为了便于下载已经把代码放在Github上了：

```bash
git clone https://github.com/Grapesea/cs144-sponge-zju2026
# 或者
git clone git@github.com:Grapesea/cs144-sponge-zju2026.git
```

这个实验略有点抽象了，体力衰竭洗洗睡了.