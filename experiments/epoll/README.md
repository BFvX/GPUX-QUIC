# Linux 高精度等待实验

本目录保留本次额外评估的源代码补丁。正式数据报服务继续使用原有计时，服务参数已经是 750 微秒。该补丁没有安装到正式服务。结果见 [同一路径的分组对照](../../reports/peak.md)。

在单独的 1.1 工作树中运行以下命令即可构建实验版。它只调整 Linux 非整毫秒的事件等待。内核调用不可用或没有权限时，程序退回 epoll_wait。

```sh
git apply --check experiments/epoll/candidate.patch
git apply experiments/epoll/candidate.patch
cmake -S GPUX-datagram -B build-experiment -DCMAKE_BUILD_TYPE=Release
cmake --build build-experiment -j 2
ctest --test-dir build-experiment --output-on-failure
```

原 BUILDINFO.json 记录发行二进制，不适用于实验补丁。请勿把实验文件覆盖到生产目录。
