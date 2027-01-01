# GPUX/2 数据报服务端

1.1 配套示例将首份冗余目标设置为 750 微秒，保留最后一份 9000 微秒。原二进制可以直接使用这个参数。回退到此前的定时只需恢复 3500 微秒。

此版本与 Windows 和 Android 的 GPUX 原生出站配套使用。TCP 使用独立的 GPUX Stream 服务。此目录仅负责 UDP。

## 构建与测试

Linux 环境需安装 CMake、C++17 工具链和 OpenSSL 3 开发文件。以下命令在本目录执行。

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2
ctest --test-dir build --output-on-failure
```

默认启用测试断言。Release 提供的静态程序来自相同的 C++ 源文件，原构建环境的编译器版本、静态依赖与 SHA-256 见 BUILDINFO.json。上述 CMake 方式使用本机动态库，文件摘要会不同。

## 部署

把 gpux_server 放入 /opt/gpux-datagram，保证可执行。按示例服务单元修改监听地址。/etc/gpux-datagram/udp.env 应由 root 持有，权限为 0600，内容为一行 `GPUX_UDP_KEY=<独立的 64 位十六进制密钥>`。两套服务使用不同的非零密钥。生成的真实凭据不要放入仓库。

附带的示例将封装上限设为 1400 字节，启用下行自适应冗余和突发预测，最少两份。校验和冗余占用额外流量。默认入站限额为每会话每秒 2000 个数据报和每秒 4 MiB，确认帧也会计入。UDP 载荷过大或速率超过配置上限时，即使线路空闲也可能丢包。
