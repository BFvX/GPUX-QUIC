# GPUX · TCP over QUIC 与 GPUX/2 数据报

本仓库保存本地定制版 Xray、Windows v2rayN、Android v2rayNG，以及配套的两个 Linux 服务端。客户端识别 `gpux://` 链接。原版客户端没有这些本地扩展。

[下载发行文件](https://github.com/BFvX/GPUX-QUIC/releases/latest) · [同期测试报告](reports/README.md) · [下载离线图表](https://github.com/BFvX/GPUX-QUIC/releases/latest/download/GPUX-vs-HY2.html) · [本地构建](BUILD.md) · [实验方法](benchmark/README.md)

## 当前测试结果

**加测结果**　交叉交换临时端口的四轮实验中，GPUX 的 1 MiB 单流下载中位数从 0.75 提高到 12.91 Mbps，长连接 P95 从 266.57 降到 254.59 ms。BBR 新连接有 1 / 120 次未完成回显。参见 [BBR 复现步骤](experiments/README.md) 与 [四轮交叉对照](reports/README.md)。实验只在独立实例上进行，本次发行文件仍使用原版拥塞控制。

### 现有线上配置

2027 年 1 月 1 日下午，两个本地独立端口经同一东京主机访问香港受控回显端。UDP 丢失在有效回包时延之外单独计数。应用 TCP 连接均完成回显。

| 线上指标 | GPUX | Hysteria 2 |
| --- | ---: | ---: |
| TCP 长连接 P50 / P95 / P99，毫秒 | 114.28 / 234.45 / 297.29 | 122.89 / 217.32 / 291.17 |
| UDP P50 / P95 / P99，毫秒 | 116.07 / 120.21 / 125.10 | 121.07 / 122.35 / 125.09 |
| UDP 未交付 | 8 / 11,520 | 1,103 / 11,520 |
| 单流 TCP 下载 / 上传，Mbps | 0.58 / 9.27 | 14.94 / 9.08 |
| 5 Mbps 持续 UDP 下行实收，Mbps | 4.96 | 4.48 |

GPUX 在本次游戏型 UDP 负载下送达率较高，独立 UDP 计数窗口的外层下行字节量约为 HY2 的 3.04 倍。当前版本的单连接 TCP 下载由 HY2 明显领先。结果只代表本次测试链路与时间段，未覆盖晚高峰或真实对局。详细报告还提供直达东京数据、并行压力测试和分方向丢包统计。

## 使用

1. Windows 用 `v2rayN-GPUX-win-x64.zip`，解压到独立的可写目录。启动后按 Ctrl+V 导入。默认本地 HTTP/SOCKS 端口为 11808，不更改系统代理，TUN 默认关闭。已有客户端运行时，请勿同时启用两套 TUN。
2. Android 常见 ARM64 手机用 arm64-v8a，模拟器或不确定架构时选择 universal，两者任选其一。在 v2rayNG GPUX 点加号扫码或导入文件。Android 使用独立应用 ID 和本地签名。
3. 链接格式见 [BUILD.md](BUILD.md)。两组凭据都属于敏感信息，请仅在自己的设备间传递。发行文件不附真实节点配置或签名私钥。

## 服务端

| 目录 | 用途 |
| --- | --- |
| [Xray-core/proxy/gpux](Xray-core/proxy/gpux) | Xray 原生出站、UDP 会话与前向纠错、QUIC 连接管理 |
| [Xray-core/main/gpux-server](Xray-core/main/gpux-server) | TCP 服务端，每条应用连接使用独立双向 QUIC 流 |
| [GPUX-datagram](GPUX-datagram) | GPUX/2 数据报服务端及 C++ 协议测试 |
| [AndroidLibXrayLite](AndroidLibXrayLite) | 从同级 Xray-core 源码构建 Android 绑定 |
| [v2rayN](v2rayN) · [v2rayNG](v2rayNG) | Windows 和 Android 的节点管理、导入导出和配置生成 |

Linux amd64 两个服务分别使用一个 UDP 端口。QUIC 服务需要匹配 SNI 的证书和独立的 32 字节随机密钥，密钥文件为 64 个十六进制字符。服务示例见 [部署模板](deploy/gpux-stream.service.example)。证书更新后需让服务重新加载证书。数据报服务使用另一把密钥，见[配置说明](GPUX-datagram/README.md)。示例中的文档地址和域名需要替换。

当前 GPUX/2 的下行自适应冗余能提高实时数据报的送达率，也会增加服务器下行流量。TCP 使用 QUIC 自身的可靠传输。断线时客户端能为后续请求重新建连，已经中断的应用请求需要上层决定是否重试。UDP 封装 MTU 为 1400 时，当前上行有效载荷最多 1324 字节。

## 版本与来源

这是展开子模块的源码快照。各项目的本地提交和对应的上游基线保存于 [REVISIONS.json](REVISIONS.json)，C++ 版本的源码哈希见 [BUILDINFO.json](GPUX-datagram/BUILDINFO.json)。更新本地分支前请保留自定义协议改动，不能直接用官方内核替换。

各目录保留各自的许可与版权说明，包括 [Xray-core](Xray-core/LICENSE)、[v2rayN](v2rayN/LICENSE)、[v2rayNG](v2rayNG/LICENSE)、[AndroidLibXrayLite](AndroidLibXrayLite/LICENSE) 和 [GPUX/2](GPUX-datagram/LICENSE)。
