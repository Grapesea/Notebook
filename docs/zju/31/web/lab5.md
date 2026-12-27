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
    报告日期: 2026 年 12 月 2 日
  </font>
</center> 


<div STYLE="page-break-after: always;"></div>

# Lab5 完整的 TCP 实现

## 实验目的

- 学习掌握TCP的工作原理
- 学习掌握TCP connection的相关知识
- 学习掌握协议栈结构

## 实验内容

- 将TCPSender和TCPReceiver结合，实现一个TCP终端，同时收发数据。
- 实现TCP connection的状态管理，如连接和断开连接等。
- 整合网络接口、IP路由以及TCP并实现端到端的通信。


## 主要仪器设备

- 联网的PC机
- Linux虚拟机

## 操作方法与实验步骤

### TCPConnection 实现

`TCPConnection` 不单独维护一套显式的枚举状态机，而是通过协调 `TCPReceiver` 和 `TCPSender`，再配合 `_is_active`、`_linger_after_streams_finish` 和 `_time_since_last_segment_received` 这三个状态量，自然地驱动完整的 TCP 状态转换。

实现时在 `libsponge/tcp_connection.hh` 中补充了接收计时变量以及三个内部辅助函数 `_send_segments()`、`_unclean_shutdown()` 和 `_check_clean_shutdown()`，整体围绕四个核心环节展开：

- **统一发送封装**：`connect()`、`write()`、`end_input_stream()`、收包和计时都会触发 `TCPSender` 产生待发送报文段。由 `_send_segments()` 统一取出这些报文段，仅在 `TCPReceiver` 已有 `ackno` 时才置位 `ACK` 并填入确认号，同时写入不超过 16 位上限的当前接收窗口大小，再推入外部输出队列。
- **入站段处理**：在 `segment_received()` 中，先检查连接是否存活并重置接收计时；遇到 `RST` 直接将双流置错并终止连接。普通报文先交给 `TCPReceiver` 重组，再在已建立初始同步的前提下把 `ACK` 和窗口信息交给 `TCPSender`（避免 `LISTEN` 或 `SYN_SENT` 阶段被无效纯 `ACK` 误触发发包）。若处于 `LISTEN` 刚收到对端 `SYN`，则调用 `fill_window()` 触发 `SYN+ACK`；若报文占用序列号空间或是 `keep-alive` 探测段且没有数据段可捎带确认，则补发一个空 `ACK`。
- **超时与异常终止**：`tick()` 同步推进接收计时和 `TCPSender` 的重传计时。一旦连续重传次数超过 `MAX_RETX_ATTEMPTS`，先清空发送队列中刚生成的重传段，再单独发送一个 `RST` 段并置错终止；连接未正常关闭就析构时也执行相同的 `RST` 清理流程。
- **正常关闭与 Linger**：当入站流已结束、出站流到达 EOF 且 `FIN` 已发送、并且所有在途字节均已确认时，满足正常关闭前提。如果入站流先于本端 `FIN` 结束，说明本端是被动关闭方，将 `_linger_after_streams_finish` 置为 `false` 即可立即关闭；否则作为主动关闭方，需要等待最近一次收包后经过 `10 * _cfg.rt_timeout` 再彻底关闭。

完成代码后在 `build/` 目录下编译并运行 `make check`，验证全部 164 项自动化测试。

### Webget 模块替换

按实验要求修改 `apps/webget.cc`：将头文件替换为 `tcp_sponge_socket.hh`，把系统提供的 `TCPSocket` 替换为基于自实现全协议栈的 `FullStackSocket`，并在读完 HTTP 响应到达 EOF 后调用 `socket.wait_until_closed()` 等待四次挥手正常结束。重新编译后通过 `make check` / `make check_webget` 验证。

### 双端模拟终端测试

`apps/lab4` 将前面实现的 `TCPConnection`、`Router` 与 `NetworkInterface` 整合在一起，通过 UDP 中继让两个虚拟主机跨路由通信。测试时由于外部中继 `cs144.keithw.org` 受网络环境和本机代理影响无法正常转发 UDP，按文档方案改用本地 Python 双端口 UDP 转发脚本，分别启动服务端与客户端完成建连、双向收发学号姓名以及 `Ctrl+D` 正常关闭验证。

## <span id='result'> 实验结果与分析 </span>

### 实验结果

- 实现TCPConnection的关键代码截图

    直接粘贴代码了.

    `libsponge/tcp_connection.hh` 新增成员与辅助函数：

    ```cpp
    bool _linger_after_streams_finish{true};
    bool _is_active{true};
    size_t _time_since_last_segment_received{0};

    //! Move segments from _sender.segments_out() to _segments_out, attaching ackno and window size
    void _send_segments();

    //! Mark both streams as errored, deactivate connection, and optionally send an RST segment
    void _unclean_shutdown(bool send_rst);

    //! Check clean shutdown prerequisites and linger timer, deactivating connection if satisfied
    void _check_clean_shutdown();
    ```

    `libsponge/tcp_connection.cc` 关键实现：

    ```cpp
    void TCPConnection::_send_segments() {
        while (!_sender.segments_out().empty()) {
            TCPSegment seg = std::move(_sender.segments_out().front());
            _sender.segments_out().pop();

            if (_receiver.ackno().has_value()) {
                seg.header().ack = true;
                seg.header().ackno = _receiver.ackno().value();
            }

            const size_t max_win = numeric_limits<uint16_t>::max();
            seg.header().win = static_cast<uint16_t>(min(_receiver.window_size(), max_win));
            _segments_out.push(std::move(seg));
        }
    }

    void TCPConnection::_unclean_shutdown(const bool send_rst) {
        _receiver.stream_out().set_error();
        _sender.stream_in().set_error();
        _linger_after_streams_finish = false;
        _is_active = false;

        if (send_rst) {
            while (!_sender.segments_out().empty()) {
                _sender.segments_out().pop();
            }
            _sender.send_empty_segment();
            TCPSegment rst_seg = std::move(_sender.segments_out().front());
            _sender.segments_out().pop();

            rst_seg.header().rst = true;
            if (_receiver.ackno().has_value()) {
                rst_seg.header().ack = true;
                rst_seg.header().ackno = _receiver.ackno().value();
            }
            const size_t max_win = numeric_limits<uint16_t>::max();
            rst_seg.header().win = static_cast<uint16_t>(min(_receiver.window_size(), max_win));
            _segments_out.push(std::move(rst_seg));
        }
    }

    void TCPConnection::_check_clean_shutdown() {
        if (!_is_active) {
            return;
        }

        const bool inbound_done = _receiver.stream_out().input_ended();
        const bool outbound_done = _sender.stream_in().eof() &&
                                   (_sender.next_seqno_absolute() == _sender.stream_in().bytes_written() + 2) &&
                                   (_sender.bytes_in_flight() == 0);

        if (inbound_done && outbound_done) {
            if (!_linger_after_streams_finish || _time_since_last_segment_received >= 10 * _cfg.rt_timeout) {
                _is_active = false;
            }
        }
    }

    void TCPConnection::segment_received(const TCPSegment &seg) {
        if (!_is_active) {
            return;
        }

        _time_since_last_segment_received = 0;

        if (seg.header().rst) {
            _unclean_shutdown(false);
            return;
        }

        _receiver.segment_received(seg);

        if (seg.header().ack && _receiver.ackno().has_value() && _sender.next_seqno_absolute() > 0) {
            _sender.ack_received(seg.header().ackno, seg.header().win);
        }

        // Passive open: in LISTEN state and just received peer's SYN
        if (_receiver.ackno().has_value() && _sender.next_seqno_absolute() == 0) {
            _sender.fill_window();
        }

        const bool keep_alive = _receiver.ackno().has_value() && seg.length_in_sequence_space() == 0 &&
                                seg.header().seqno == _receiver.ackno().value() - 1;
        const bool need_ack = _receiver.ackno().has_value() && (seg.length_in_sequence_space() > 0 || keep_alive);

        if (need_ack && _sender.segments_out().empty()) {
            _sender.send_empty_segment();
        }

        _send_segments();

        // If inbound stream ended before outbound FIN was sent, no need to linger after streams finish
        const bool outbound_fin_sent =
            _sender.stream_in().eof() && (_sender.next_seqno_absolute() == _sender.stream_in().bytes_written() + 2);
        if (_receiver.stream_out().input_ended() && !outbound_fin_sent) {
            _linger_after_streams_finish = false;
        }

        _check_clean_shutdown();
    }

    void TCPConnection::tick(const size_t ms_since_last_tick) {
        if (!_is_active) {
            return;
        }

        _time_since_last_segment_received += ms_since_last_tick;
        _sender.tick(ms_since_last_tick);

        if (_sender.consecutive_retransmissions() > TCPConfig::MAX_RETX_ATTEMPTS) {
            _unclean_shutdown(true);
            return;
        }

        _send_segments();
        _check_clean_shutdown();
    }
    ```

- 运行make check命令的运行结果截图

    <img src="figures/lab5/1.png" style="zoom:50%;" />

- 重新编写webget.cc的代码截图

    直接粘贴代码了.

    ```cpp
    #include "tcp_sponge_socket.hh"
    #include "util.hh"

    #include <cstdlib>
    #include <iostream>

    using namespace std;

    void get_URL(const string &host, const string &path) {
        string request = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
        FullStackSocket socket;
        socket.connect(Address(host, "http"));
        socket.write(request);

        while (!socket.eof()) {
            cout << socket.read();
        }

        socket.wait_until_closed();
    }
    ```

- 重新测试webget的测试结果展示

    <img src="figures/lab5/2.png" style="zoom:50%;" />

- 最终测试中服务器和客户端的运行（连接、数据传输和结束）截图

    实际上一开始按文档测是失败的，所以采取了如下策略：

    * 终端1：

        ```bash
        python3 -c '
        import socket, select
        sx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sx.bind(("127.0.0.1", 3000))
        sy.bind(("127.0.0.1", 3001))
        px = py = None
        print("Bouncer ready: 127.0.0.1:3000 <-> 127.0.0.1:3001")
        while True:
          r, _, _ = select.select([sx, sy], [], [])
          if sx in r:
            data, px = sx.recvfrom(65535)
            if py and data: sy.sendto(data, py)
          if sy in r:
            data, py = sy.recvfrom(65535)
            if px and data: sx.sendto(data, px)
        '
        
        # 打印出来：
        # Bouncer ready: 127.0.0.1:3000 <-> 127.0.0.1:3001
        ```

    * 终端 2（build/ 目录下启动 server）:

        ```bash
        ./apps/lab4 server 127.0.0.1 3000        
        ```

    * 终端 3（build/ 目录下启动 client）：

        ```bash
        ./apps/lab4 client 127.0.0.1 3001
        ```

        结果：

        ![](./figures/lab5/3.png)

        （输入完之后先左边 ctrl+D，后右边 ctrl+D，结果左侧关闭时间较长，右侧关闭较快）

        

### 思考题

- ACK标志的目的是什么？ackno是经常存在的吗？

    `ACK` 标志用于指明 TCP 首部中的确认号字段 `ackno` 是否有效，只有 `ACK` 置位时，对端才会把 `ackno` 当作累积确认号来处理。`ackno` 并不是一直存在的：在本端收到对端的 `SYN` 之前（如主动建连刚发出第一个 `SYN` 或处于 `LISTEN` 等待建连时），本端还不知道对端的初始序列号，`TCPReceiver::ackno()` 为空，此时不能置 `ACK` 标志。收到对端 `SYN` 后 `ackno` 才生效，之后的绝大多数报文段都会携带 `ACK` 和当前确认号。

- 请描述TCPConnection的代码中是如何整合TCPReceiver和TCPSender的。

    `TCPConnection` 内部同时封装了 `_receiver` 和 `_sender`，在收发与生命周期三个层面完成协同。收到报文段时，先交给 `_receiver` 更新接收窗口和确认号，再把其中的 `ACK` 与窗口信息转发给 `_sender` 推进发送进度；若被动收到 `SYN` 或需要回复确认但暂无数据可发，则触发 `_sender` 生成 `SYN` 或空段。所有待发段统一经 `_send_segments()` 从 `_sender` 取出，补齐来自 `_receiver` 的 `ackno` 与 `window_size` 后再输出给下层。此外，`tick()` 与关闭逻辑同时统筹双方的计时、重传超限复位以及双向流结束后的 `linger` 等待，使两个独立模块对外表现为一条完整的全双工 TCP 连接。

- 在最终测试中服务器和客户端能互连吗？如果不能，你分析是什么原因？

    直接按文档连接 `cs144.keithw.org` 的 `3000/3001` 端口时无法互连，改用本地 Python UDP 双端口转发后可以正常互连并收发数据。直接测试失败是因为 `apps/lab4` 依赖 UDP 中继转发底层以太网帧，一方面官方中继服务器本身存在不稳定或公共端口被占用的问题，另一方面本机代理软件的 TUN 模式会劫持 DNS（解析为 Fake-IP）并影响 UDP 双向转发，导致客户端发出的帧无法送达服务端。改用本地回环 `127.0.0.1` 的双端口转发后，两端通过各自的路由器、网络接口和 TCP 协议栈顺利完成建连与通信。

- 在关闭连接的时候是否两端都能正常关闭？如果不能，你分析是原因？

    两端都能正常关闭，双方终端最终都打印了 `TCP connection finished cleanly.` 并正常退出。测试中先在左侧服务端按 `Ctrl+D`，再在右侧客户端按 `Ctrl+D`，可以看到右侧很快退出而左侧耗时明显更长，这正体现了 TCP 的 `TIME-WAIT`（linger）机制：右侧先收到对端 `FIN` 时本地出站流尚未结束，属于被动关闭方，无需 linger，在自己的 `FIN` 得到确认后即可直接关闭；左侧作为主动关闭方则需保持 `TIME-WAIT` 等待 `10 * _cfg.rt_timeout`（默认约 10 秒），确保最后一个 `ACK` 丢失时仍能响应对端重传的 `FIN`，超时后才彻底退出。

## 讨论、心得

为了便于下载已经把代码放在Github上了：

```bash
git clone https://github.com/Grapesea/cs144-sponge-zju2026
# 或者
git clone git@github.com:Grapesea/cs144-sponge-zju2026.git
```

\