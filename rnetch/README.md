# GPUX 1.1 游戏客户端 · rnetch 0.2.5

该 Windows x64 包只匹配 `bf6.exe` 的 UDP。游戏的 TCP、其它进程、系统代理和 TUN 不在这条规则内。程序不安装或替换驱动。启动需要已安装且处于手动、停止状态的匹配版 netfilter2。先关闭游戏和其它 rnetch 实例。若驱动仍在使用，请先检查占用情况。

## 使用

1. 将整个压缩包解压到新的、仅自己可访问的本地目录。保留原目录以便回退。
2. 如果已经有同一服务的私有配置，将原来的 `bf6-isif.xml` 复制到新目录的 `GPUX.ps1` 旁。否则复制 `bf6-isif.example.xml` 并改名为 `bf6-isif.xml`。填写自己的 GPUX/2 数据报服务器地址、端口和独立的 64 位十六进制 UDP 密钥。请勿把真实配置加入 Git。
3. 运行 `Check-BF6.cmd` 检查文件、签名、IPv4 出口和规则。检查不会启动驱动。制作发行包的机器上应先在本地解锁并审阅来自互联网的脚本，实际执行以本机的 PowerShell 策略为准。
4. 运行 `Start-BF6.cmd` 并确认管理员提示。用 `Status-BF6.cmd` 查看是否启动成功，再打开游戏。结束后退出游戏并运行同目录的 `Stop-BF6.cmd`。启动和停止命令仅向本副本发送请求，请用状态和日志核实结果。
5. 要回退时，先停止新副本，确认进程退出和驱动释放，再从原目录启动旧版。不要同时运行两套。

GPUX/2 启动时同时认证三个 UDP 源端口，首个成功的会话负责全部游戏流量，其余会话关闭。选路只发生在启动时。不同源端口可能经过同一线路，握手较快也不能保证整局 P95 最低。兼容单路服务时可在打开此副本前为当前终端设置 `GPUX_UDP_CANDIDATES=1`。下行 750 微秒和 9000 微秒在服务端控制。示例中的上行纠错关闭。

## 从源码构建

在 Windows x64、Rust MSVC 工具链、Visual Studio C++ 生成工具及 Windows SDK 环境中，在此目录执行以下命令。最低 Rust 版本请查看 Cargo.toml。

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --locked --release --bin rnetch --example gpux_latency
```

测试使用本机回环地址。一些测试需要允许 IPv6 回环 TCP。单独编译的程序文件哈希可能不同。要准备完整目录，请从已核验的 rnetch 应用包选择含 NetFilter 运行文件及其来源说明的 native 目录，在 PowerShell 7 中执行以下命令。输出目录必须为空或不存在。

```powershell
./Build.ps1 -RuntimeDirectory 'D:/trusted-rnetch/native'
```

该脚本只构建和打包文件，输出到上一级的 `out/rebuilt/rnetch-GPUX-1.1`。它锁定运行库哈希，更新本次构建的可执行文件校验值，收集 Rust 依赖许可，不读取节点文件、不启动代理或驱动。运行时依赖由应用包提供，仓库不含 SDK 头文件。历史第三方说明见 THIRD_PARTY_NOTICES.md，本发行包没有附带 WinDivert、Electron 或旧版 C++ 组件。
