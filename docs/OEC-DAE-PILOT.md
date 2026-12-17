# OEC 1.0.1 Preview 管理说明

仅用于已登记的试用设备。正式版 v1.0.0、通道索引、R2 和 Guide 保持原样，已有设备不自动切换 DAE。安装和升级前先确认独立救援 SSH 可实际登录。

## 发布

直接从 `main` 在 ARM64 环境构建候选包，无需切换分支。GitHub 显示名称为 `v1.0.1 Preview`，强制勾选 Pre-release 并关闭 Latest。签名清单沿用设备识别的 `pilot` 通道和三段数字版本。工作流仅有读取权限。构建使用临时密钥检查签名格式，上传的候选压缩包不含任何签名私钥或测试签名。管理员在原签名主机用 Python 3.9+ 和 OpenSSL 3 执行以下命令，三个参数均取自同一次成功的工作流。

```bash
python3 -I scripts/publish-oec-pilot.py ARTIFACT_ID ZIP_SHA256 COMMIT_SHA
```

使用本机已有的 Ed25519 PKCS#8 私钥路径，文件权限应为 0600 或 0400。脚本读取 `TY_SIGNING_KEY` 或在终端询问路径。GitHub 使用当前主机的 `GH_TOKEN`、`GITHUB_TOKEN`、已登录的 gh 或本机终端隐藏输入。仓库权限需要 Actions 读取和 Contents 写入。私钥和令牌均不得上传至 GitHub 仓库、构建产物或聊天。

脚本核对工作流、提交、压缩包摘要和文件清单，在本机签名并用原项目公钥验签。它只创建 v1.0.1 预发布，六个资产在草稿阶段逐项核对摘要，禁止覆盖同名标签。若失败先检查草稿和标签。已有匹配草稿可续传，不会替换冲突资产。候选包保留 30 天，过期后需要重新构建并核对新的编号、提交和摘要。

## 首次预装

预览版发布以后取 v1.0.1 的 `bootstrap-oec.sh`，按签名主机输出的 SHA-256 校验脚本。全新 ARM64 Armbian 上只选一条执行。

```bash
sudo bash bootstrap-oec.sh
sudo bash bootstrap-oec.sh --dae-version 2.1.1
```

默认安装 DAE 2.1.3。两种选择都会先验证并保存两个官方 ARM64 包，初始代理开关关闭。使用 `--package-dir` 时应把同一 Release 六个资产放在一起，系统依赖仍需 apt 联网。中断后使用相同版本参数重试。安装完成后重跑 bootstrap 只重试初始化，明确要求改版本会被拒绝。

## 已安装的 1.0.0

旧版没有切换命令。确需试用时，先在设备上把本次预发布的六个资产放到同一目录，再进入该目录执行以下命令。软件升级可能短暂重启管理服务，设备已有的 DAE 暂时保持原版本。

```bash
sudo /usr/local/libexec/ty-gateway-update apply-local --channel pilot --expect-version 1.0.1 \
  --bundle "$PWD/release.json" --artifact "$PWD/ty-gateway-oec-overlay.tar.gz"
sudo ty-dae-switch --cache-from "$PWD"
```

## 救援通道切换

```bash
sudo ty-dae-switch 2.1.1
sudo ty-dae-switch 2.1.3
/usr/bin/dae --version
systemctl is-active dae.service
```

两条切换命令按需选一条。缓存位于 `/var/lib/ty-gateway-dae/`。切换只替换 DAE 可执行文件，保留地理数据、服务单元、兼容补丁和策略。不会安装 deb 的服务脚本或变更自启状态。原来正在运行的 DAE 会短暂停止，切换后检查配置、主进程和内核兼容状态。未运行的 DAE 保持关闭。遇到配置、启动或健康检查失败会尝试恢复旧程序和原运行状态。若恢复也失败，保留 SSH 会话，检查 `systemctl status dae.service`。请勿在切换中断电。

通过上述检查仍需在 OEC 上实际验证代理与直连、DNS、救援 SSH、重启后的状态和客户端访问。ARM64 构建机不验证 OEC 内核上的 eBPF 接管。
