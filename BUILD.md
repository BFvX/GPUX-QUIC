# GPUX 的本地构建

本目录包含 Xray-core、AndroidLibXrayLite、v2rayN、v2rayNG 和 rnetch。初始导入的基线见 `REVISIONS.json`，1.1 的代码以本仓库发行标签为准。源代码包已展开 HEV 的子模块和 Windows 热键库。保持这些文件夹的相对位置，Android 绑定使用同级目录中的 AndroidLibXrayLite 和 Xray-core。

## 重新构建

在项目根目录用 PowerShell 7 执行以下命令。在原电脑上可直接复用项目内的 .tools。脚本只在本地构建，结果写入 out/rebuilt。不会上传代码、部署服务器、修改正在使用的客户端或开启 TUN。

```powershell
./Rebuild.ps1 -Target All -SignAndroid
```

也可以选择 Windows、Server、Android 或 Tests。若不传 `-SignAndroid`，Android 输出为待签名的 release APK。Windows 版为自包含 x64 便携程序。Server 仅构建 Linux amd64 版 QUIC 伴随服务，需与已运行的 GPUX/2 数据报服务配合。

在另一台开发机上构建时需要下列环境。

- Windows x64 和 PowerShell 7。Go 工具链由脚本选择，需可用的 Go 版本管理功能。Windows GUI 使用 .NET 10 SDK。
- Android 需要 JDK 21、Android SDK、项目指定的 platform、build-tools 和 NDK，设置 JAVA_HOME、ANDROID_HOME。Gradle 由项目 wrapper 提供。Windows 完整单测还使用 Git for Windows 的 sh。
- 把 gobind 加入 PATH。工具模块为 `golang.org/x/mobile@v0.0.0-20261210021432-8278c22f72ca`。Windows 上设置用户可写的 GOBIN 与 GOMOBILE。RelativeMobile.ps1 从该模块创建项目内的 gomobile 副本，将自动生成的 go.mod 中的本机绝对路径改成相对路径，避免将构建者的用户目录写入 APK。全局 Go 缓存不变。
- Python 3 仅用于本地签名和检查。签名时使用独立 PKCS#12 文件，口令由当前 Windows 用户的 DPAPI 保护。请自行备份签名材料。换电脑后若没有同一把签名密钥，重新生成的 APK 不能覆盖原安装。
- 常规编译直接使用已生成的 protobuf 文件。更新协议字段后请同步重新生成 config.pb.go。
- 构建缓存、SDK、私钥、真实节点和用户配置均不在源码包内。首次构建需要下载公开依赖。已安装部分脚本工具并不代表已授予其他电脑 SDK 许可。

## 独立的游戏客户端

上面的 All 只构建 Xray 系列。BF6 用的 rnetch 是独立的 Rust 程序，见 [构建与打包](rnetch/README.md)。C++ 数据报服务沿用原有二进制，通过 [服务参数](GPUX-datagram/gpux-datagram.service.example) 设置 750 微秒。构建 1.1 无需运行历史 BBR 实验脚本。

## 接口

Xray 原生出站的协议名是 `gpux`。settings 需要 address、port、udpPort、serverName、password、udpKey，mtu 默认 1400。address 为入口 IP 字面量，serverName 用于 TLS 证书校验。端口必须不同，两把密钥必须为不同的非零 32 字节十六进制值。

```text
gpux://<QUIC_KEY_HEX>:<UDP_KEY_HEX>@<IP>:<QUIC_PORT>?udp=<UDP_PORT>&sni=<TLS_NAME>#<LABEL>
```

连接到 TCP 目标时，客户端使用已校验服务器证书的 QUIC 连接，每条双向流承载一个应用连接。服务端先鉴权再解析目标，禁止连接内网和本机地址。数据报使用独立的 GPUX/2 通道。仅在 UDP 目标为域名时，客户端通过 QUIC 流向服务端查询可用地址。断线后新的 TCP 请求会重新建连，中途失败的 TCP 请求由应用决定是否重试。

## 检查

- `Rebuild.ps1 -Target Tests` 运行内核的相关包测试和 Windows ServiceLib 测试。
- Android 构建会执行 Playstore Debug 单测、编译和组包，随后生成 release。签名脚本检查签名、ABI、内核、路由表和 16 KB 对齐。
- `qa/WinCheck` 使用虚拟节点调用 Windows 批量导入和配置生成流程。它只生成文件。可在 Xray-core 下用 `go run ../qa/parse.go <配置路径>` 离线解析，必要时把 XRAY_LOCATION_ASSET 指向三份 dat 文件所在目录。
- 本地安装包属于自维护分支。合并上游变更后应重新跑测试。原版安装器不包含 GPUX 协议。
