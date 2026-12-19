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

## 测试机交付前封装

仅含 `ty-factory-reset` 的新版 Preview 支持。命令不会随安装、升级、开机或客户页面自动执行。只在自己刚预装、可信的 OEC 本地终端或局域网直连 SSH 使用。请勿通过 FRP 救援入口操作。操作前应确保主路由提供 DHCP，OEC 的有线接口自动连接并自动获取 IPv4 和 DNS。固定 IP、独立 FRPC 配置、未完成的更新及自定义 DAE 主配置会阻止封装。

先核对 Cloud 设备的方案、备注和订阅。原有订阅预绑定会保留，测试订阅应提前移除或换成该客户的订阅。没有绑定时可交付后再添加。

```bash
sudo ty-factory-reset --check
sudo ty-factory-reset
```

第一条只检查本机。第二条要求输入已知的 Cloud 管理后台 HTTPS 根地址、管理员密码及设备完整 MAC。后台域名须与预装 Cloud 一致，可使用不同端口。请勿输入设备接口路径、SSH 密码或把密码写在命令行。登录只在内存中维持，结束时请求退出。工具核对设备 ID、MAC 和配置版本，调用已有管理员反激活接口，再读取有效的 MAC 待激活登记。登录失败或状态未确认时不清理本机。若反激活已提交但响应丢失，可重新执行，遇到新身份会停止。

确认后会撤销旧身份及云端客户偏好、规则、命令和 FRP 登记。清除设备上的 TY 身份、自动 FRPC 配置、节点和订阅缓存、本地管理密码、TY 网络设置、升级备份与回滚历史。保留系统、MAC、SN、TY 软件、已装 DAE 和离线切换包。关闭 DHCP、局域网 DNS 和 DAE，自检后关机。此操作不负责清理系统账号、SSH 密钥、系统日志或外部备份，交付前另行核查。它不提供存储介质安全擦除。

中断时不要交付。先检查后台，排除故障后在直连终端重新执行。清理中断会保留启动保护，成功后保护持续到本次关机。**确认关机后断电装箱，不要在测试网络再次开机。** 下次客户联网开机时，Agent 会用新密钥认领同一 MAC，获得新编号。待激活登记通常有效 30 天，以后台到期时间为准。过期需重新预登记。客户需重新设置本地管理密码。

### 已装旧包的测试机只补封装命令

待新版 Preview 发布后，在原设备执行。用已安装的验签工具和项目公钥验证同一批次的两个文件，只提取封装命令，不运行安装器，不修改 DAE 或激活状态。已有设备不会自动执行此操作。

```bash
sudo bash <<'INSTALL'
set -euo pipefail
umask 077
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir "$d/cache"
for name in release.json ty-gateway-oec-overlay.tar.gz; do
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 300 \
    "https://github.com/tikkacn/TY-Gateway/releases/download/v1.0.1/$name" -o "$d/$name"
done
/usr/local/bin/ty-release-fetch stage-local -json -channel pilot \
  -public-key /etc/ty-gateway/release-public.pem -output-dir "$d/cache" \
  -bundle "$d/release.json" -artifact "$d/ty-gateway-oec-overlay.tar.gz" >"$d/result"
staged=$(python3 -I -c 'import json,sys
r=json.load(sys.stdin)
if r.get("version") != "1.0.1": raise SystemExit("Unexpected release")
print(r["staged"])' <"$d/result")
helper="$staged/payload/usr/local/bin/ty-factory-reset"
[[ "$staged" == "$d/cache/"* && -f "$helper" && ! -L "$helper" ]]
install -o root -g root -m 0700 -- "$helper" /usr/local/bin/ty-factory-reset
/usr/local/bin/ty-factory-reset --check
INSTALL
```

只有本机检查通过并确认可交付时，才单独运行 `sudo ty-factory-reset`。如取到旧版同名包，验签后的目录没有该命令，安装会停止。
