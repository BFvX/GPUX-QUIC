# GPUX + BBR 隔离实验

本页记录 v1.0.0-lab.1 的实验。复现请检出该历史标签。v1.1.0 已经在客户端和服务端启用 BBR，无需再使用 overlay。请勿把临时二进制和发行文件混用。

## 改动

`bbr_overlay.py` 只为 Go 构建器生成一个 overlay，原有文件保持不变。在客户端建立 QUIC 连接和服务端接收 QUIC 连接后，调用 Xray 已有的 `congestion.UseBBR`，选择 `bbr.ProfileStandard`。其余 TLS、认证、流管理、超时、UDP 路径与纠错配置保持相同。v1.0.0-lab.1 常规构建未显式设置拥塞控制器，绑定的 quic-go 在 sent_packet_handler.go 中以 Reno 模式初始化。

## 本地复现

在源码根目录运行以下 PowerShell 步骤。临时目录保存本机路径，不要提交生成的 overlay、测试配置或凭据。

```powershell
python ./experiments/bbr_overlay.py ./Xray-core ./out/cc-test
Push-Location ./Xray-core
try {
  $overlay = (Resolve-Path ../out/cc-test/overlay.json).Path
  go test "-overlay=$overlay" -count=3 ./proxy/gpux/...
  go build "-overlay=$overlay" -buildvcs=false -trimpath -ldflags '-s -w -checklinkname=0' -o ../out/cc-test/xray-bbr.exe ./main
  $previous = @($env:GOOS, $env:GOARCH, $env:CGO_ENABLED)
  try {
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    go build "-overlay=$overlay" -buildvcs=false -trimpath -ldflags '-s -w -buildid=' -o ../out/cc-test/gpux-stream-bbr ./main/gpux-server
  } finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $previous
  }
} finally {
  Pop-Location
}
```

## 试验设计

在授权的测试环境中分别运行标准版和实验版 GPUX 服务端，限制测试端点来源，并通过独立端口和临时凭据连接。两个客户端的物理网卡以及其他参数一致。每轮重新建立会话，在四轮中按 A、B、B、A 交换两个测试端口。第三个 HY2 客户端连接同一出口机器，供同期参考。每轮使用独立的 TCP 流发送相同的交互探测。

`run_cc.py` 用三个本地 SOCKS 端口复现每轮客户端工作负载。其标准输入与 [benchmark](../benchmark/README.md) 的临时回显端返回值相同。每轮使用不同的输出文件。测试数据、登录信息和临时节点文件均由测试者自行管理。只应向受控的回显端发送测量流量。

在第二组里，`--server-only` 表示原版客户端和 BBR 客户端连到同一个试验 BBR 服务端，使用两个独立的 SOCKS 端口。这个模式不读第三个 HY2 端口。每轮同时发 16 秒探测，交替测量 8 MiB 下载与 2 MiB 上传，跑三轮。示例中的入口均为本机端口，文档地址须自行替换。

```sh
python run_cc.py --reno 11001 --bbr 11002 --hy2 11003 --echo 192.0.2.7 --round 1 --output results/crossover-1.json
python run_cc.py --server-only --reno 11001 --bbr 11002 --echo 192.0.2.7 --round 1 --output results/interop-1.json
```

运行前先在本地创建空的 results 目录。输出为诊断数据，请勿将它加入源码提交。

第三组专门控制测试顺序，使用 [fair_rates.py](../benchmark/fair_rates.py)。将原版客户端和实验客户端连接同一个临时 BBR 服务器，以 HY2 为参照。该组对每次 8 MiB 下载均设置 8 秒的空闲间隔，按轮次依次轮换三种条件的顺序，每轮另有一次三方同时下载。并发时使用同步屏障等待三个远端连接全部就绪，计时不包含建立隧道的过程。
