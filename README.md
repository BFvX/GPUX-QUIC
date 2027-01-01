# GPUX 1.1 · TCP over QUIC 和 GPUX/2

[下载 1.1](https://github.com/BFvX/GPUX-QUIC/releases/tag/v1.1.0) · [晚高峰实测](reports/peak.md) · [下载离线交互图表](https://github.com/BFvX/GPUX-QUIC/releases/download/v1.1.0/GPUX-Peak.html) · [构建](BUILD.md) · [测量方法](benchmark/README.md)

## 这次改了什么

- 数据报服务将首份下行纠错目标从 3500 改为 **750 μs**，末份保留 **9000 μs**。自适应 2–3 份和突发丢包预测继续启用。本次发行采用标准计时。高精度候选在 Linux 上尝试 epoll_pwait2，原实现使用 epoll_wait。配置中的时间是目标值，调度唤醒和发送队列都会影响实际间隔。 额外实验的[计时补丁](experiments/epoll/README.md)仅供复现。
- GPUX Stream 的 QUIC 客户端与服务端启用 BBR standard。系统全局 TCP 策略保持不变，旧客户端可继续连接。
- Windows、Android 和按进程转发的游戏客户端首次建立 GPUX/2 会话时，用三个 UDP 源端口独立认证。首个成功的会话发送业务数据，其余退出。一次认证的快慢不代表后续 P95，候选可能经过同一路由。会话中不轮换节点。
- 本仓库为自维护分支，原版客户端没有这些协议扩展。发行文件不包含真实节点、签名私钥或个人配置。

## 晚高峰表现

2027 年 1 月 1 日，北京时间。最新一组线上直达东京的 GPUX 数据报共 13,440 包，P50 / P95 / P99 为 66.27 / 69.62 / 78.01 ms，未交付 44 包（0.327%）。

| 项目 | GPUX | HY2 |
| --- | ---: | ---: |
| 同一外层路径，东京 UDP P50 / P95 / P99，ms | 72.69 / 76.65 / 83.59 | 71.12 / 76.42 / 77.42 |
| 同一外层路径，东京 UDP 未交付 | 172 / 30,720 | 5,058 / 30,720 |
| 线上经东京到香港，长连接 TCP P95，ms | 328.97 | 225.39 |
| 线上经东京到香港，单流 TCP 下载 / 上传，Mbps | 6.55 / 8.85 | 8.88 / 8.86 |

表中前两项来自第一组同一路径隔离实验，使用相同外层端口，关闭启动选路。后两项来自线上独立客户端，香港为受控回显终点。TCP 下载中位数在升级前为 0.83 Mbps，换用 BBR 后有所改善。TCP 尾延迟仍有波动。数据来自合成流量，未测实际游戏对局。

## 客户端使用

1. **Windows** 请选择 `v2rayN-GPUX-1.1-win-x64.zip`。解压到新的可写目录，在主窗口按 Ctrl+V 导入自己的 `gpux://` 链接。默认只监听本地 11808，保持系统代理不变，TUN 关闭。不要同时启用两套 TUN。
2. **Android** 常见 ARM64 设备选择 arm64-v8a，模拟器或不确定架构的设备可用 universal。升级时优先沿用原包类型。同一独立应用 ID，沿用上一版签名。在 v2rayNG GPUX 中扫码或导入私有文件。
3. **BF6** 请选择 `rnetch-GPUX-1.1-win-x64.zip`。使用独立文件夹和同一数据报配置，规则仅匹配 `bf6.exe` 的 UDP。需要已安装且可用的匹配版 netfilter2。先退出游戏、停止旧实例，再启动新版本。[使用与回退说明](rnetch/README.md)
4. **兼容单路** 在新终端为目标程序设置 `GPUX_UDP_CANDIDATES=1` 后启动。不要修改机器全局环境变量。旧版本见 [v1.0.0-lab.1](https://github.com/BFvX/GPUX-QUIC/releases/tag/v1.0.0-lab.1) 和[历史测试](reports/README.md)。
5. 链接、二维码和私有配置须保密。更新客户端前请保存旧目录和旧安装包，先检查 SHA256SUMS.txt。若需要回退，先退出新版，再从旧目录启动。安卓降级前先安全导出配置。

## 服务端

| 目录 | 用途 |
| --- | --- |
| [Xray-core/proxy/gpux](Xray-core/proxy/gpux) | Xray 原生出站、UDP 会话与前向纠错、QUIC 连接管理 |
| [Xray-core/main/gpux-server](Xray-core/main/gpux-server) | TCP 服务端，每条应用连接使用独立双向 QUIC 流 |
| [GPUX-datagram](GPUX-datagram) | GPUX/2 数据报服务端及 C++ 协议测试 |
| [AndroidLibXrayLite](AndroidLibXrayLite) | 从同级 Xray-core 源码构建 Android 绑定 |
| [v2rayN](v2rayN) · [v2rayNG](v2rayNG) | Windows 和 Android 的节点管理、导入导出和配置生成 |
| [rnetch](rnetch) | 独立的 BF6 UDP 客户端及构建、检查、启动和停止脚本 |

Linux amd64 两个服务分别使用一个 UDP 端口。QUIC 服务需要匹配 SNI 的证书和独立的 32 字节随机密钥，密钥文件为 64 个十六进制字符。服务示例见 [部署模板](deploy/gpux-stream.service.example)。证书更新后需让服务重新加载证书。数据报服务使用另一把密钥，见[配置说明](GPUX-datagram/README.md)。示例中的文档地址和域名需要替换。

当前 GPUX/2 的下行自适应冗余能提高实时数据报的送达率，也会增加服务器下行流量。TCP 使用 QUIC 自身的可靠传输。断线时客户端能为后续请求重新建连，已经中断的应用请求需要上层决定是否重试。UDP 封装 MTU 为 1400 时，当前上行有效载荷最多 1324 字节。

## 版本与来源

初始源码快照的本地提交和上游基线保存于 [REVISIONS.json](REVISIONS.json)，C++ 版本的源码哈希见 [BUILDINFO.json](GPUX-datagram/BUILDINFO.json)。更新本地分支前请保留自定义协议改动，不能直接用官方内核替换。1.1 的最终代码以本仓库标签为准。

各目录保留各自的许可与版权说明，包括 [Xray-core](Xray-core/LICENSE)、[v2rayN](v2rayN/LICENSE)、[v2rayNG](v2rayNG/LICENSE)、[AndroidLibXrayLite](AndroidLibXrayLite/LICENSE)、[GPUX/2](GPUX-datagram/LICENSE) 和 [rnetch](rnetch/LICENSE)。
