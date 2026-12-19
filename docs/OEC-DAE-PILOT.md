# OEC 1.0.1 Preview 管理说明

仅用于已登记的试用设备。正式版 v1.0.0、通道索引、R2 和 Guide 保持原样，已有设备不自动切换 DAE。安装和升级前先确认独立救援 SSH 可实际登录。

## OEC 中文数字菜单

在可信的 ARM64 Armbian 交互终端上执行。需要 Python 3、curl 和 sudo。新机直接进入一键向导。已有 TY 的设备打开维护菜单，不会重新安装或切换版本。若使用 root 可省略 sudo。菜单作为单独的 Release 附件分发，未包含在 overlay 签名内。新版校验用到 OpenSSL 3。固定入口会先核对菜单附件摘要，已安装旧菜单的机器也可用此命令更新菜单。安装软件时仍核对安装脚本、项目公钥和签名包。

```bash
curl -fsSL https://raw.githubusercontent.com/tikkacn/TY-Gateway-Releases/main/install | sudo bash
```

### 新机一键预装

1. 默认核对 SN 和 MAC，按回车显示厂商区、设备树与当前网口的读数。对照写号记录，确认两项都正确才输入 `y`。不正确请按 `n` 或回车，脚本会直接退出。若厂商区 SN 不可读，请先查看写号工具的回读记录，无法确认请退出。
2. 第一问直接输入 `n` 可跳过人工核对。程序仍会检查网口与 MAC 冲突。第一问输入 `0` 退出，输入 `m` 只安装或更新维护菜单并打开它。
3. 选择 TY Gateway。输入 `1` 选最新正式版、`2` 选最新预览版、`3` 按序号或完整版本号指定版本。
4. 独立选择 DAE。输入 `1` 从 daeuniverse/dae 查询最新正式版，`2` 从带 SHA-256 的官方 ARM64 deb 正式版中按序号或版本号选择。排除 nightly、草稿和预发布包。不提供任意下载地址。
5. 复核网口、MAC、TY 和 DAE，输入 `y` 后才保存菜单并开始预装。前面取消不会安装 TY 或 DAE。安装可能触发自动认领，请确保该 MAC 已预登记。使用交付检查前核对实际版本和初始化情况。

如果原 TY 安装器不支持所选 DAE，向导会先校验上游安装包的大小、摘要、架构和版本，再执行原安装器。基础版本安装完毕后，在代理停止时仅替换 DAE 程序，保留原有服务、规则和地理数据。向导会验证版本和当前配置，替换后的校验失败会恢复原程序。若提示 TY 已装但 DAE 未通过验证，请选 1 核对版本，再用 9 重试，暂勿交付。此时 TY 可能已经认领。上游包使用官方发布摘要校验，独立于 TY 的签名。静态校验无法保证客户网络上实际转发正常。

### 手动校验菜单

也可以下载同一份脚本并手动校验后执行。

```bash
curl -fsSL 'https://github.com/tikkacn/TY-Gateway-Releases/releases/download/v1.0.1/ty-oec-menu.sh' -o ty-oec-menu.sh &&
echo 'a7053affc127a4d081a242f51e22b51fa6ee494ca4178a432c4f08be69ac6e6a  ty-oec-menu.sh' | sha256sum -c - &&
sudo bash ty-oec-menu.sh
```

以后输入 `oec` 打开维护菜单。root 可直接进入，普通用户按系统的 sudo 设置验证权限。原命令 `sudo ty-oec` 仍可用。已装旧菜单的设备只需重新运行上方一键脚本一次。更新菜单不会重装 TY、改动自动更新设置或激活设备。v1.0.1 是菜单附件存放位置，实际安装版本由菜单选择。

| 选项 | 用途 |
| --- | --- |
| 1 | 查看本机版本、凭据是否存在、服务状态和本地管理地址。凭据存在不代表云端在线。 |
| 2 | 只读核对设备树 SN、网口实际 MAC 及可读的厂商区值。 |
| 3 | 排查镜像固定 MAC，核对 RKDevInfoWriteTool 回读的 LAN MAC。 |
| 4 | 重新进入一键安装向导，仅限新机及中断的预装。 |
| 7 | 只检查本机交付条件。旧包缺少工具时会从签名包临时加载。 |
| 8 | 输入 RESET、后台登录信息和本机 MAC，核实云端反激活后清理并关机。 |
| 9 | 切换 DAE。保留预览版的 2.1.3 与 2.1.1 离线入口。关闭代理后可选 3 在线选择最新或指定版本。 |
| 10 | 重试初始化规则与节点，不重装。 |
| 11 | 升级现有设备。可选最新预览版、最新正式版或指定更高版本，保留设备身份和 DAE 版本。 |
| 12 / 0 | 设置上海时区 / 退出。 |

TY 预装和升级优先读取 R2 目录。缺少对象或出现网络故障时，改用独立的 TY-Gateway-Releases。两者都不需要在设备上填写 GitHub 令牌。历史安装器通过向导获得本地文件，避免其内置网址失效。证书、内容摘要或签名错误会停止操作。按 `v主版本.次版本.修订号` 数值从高到低排序，按 GitHub 预发布标记区分通道。跳过草稿、未发布项目，以及缺少安装器、验签工具、清单、安装包或 SHA-256 的条目。拉取失败或验签不通过会停止，不自动换通道。选 11 时只提供更高版本，不支持就地降级或覆盖同号版本。只需切换 DAE 可用 9。

历史安装包的服务和出厂功能可能不同，交付前请先用 7 检查。每次操作都会显示选中的 TY 版本，确认后才安装。

已测试完的机器可直接选 7、8。请先在后台核对订阅预绑定，使用局域网直连，详见下方交付说明。原来的 1.0.0 及旧 Preview 均无需为此重装。此菜单不会自动反激活任何设备。

### 多台设备使用同一镜像

保留原有的 Windows 写号流程。刷完 Armbian 后逐台用 **RKDevInfoWriteTool** 写入各自的 SN、LAN MAC 并回读，记录工具设置和地址。优先使用设备原有的唯一地址。勾选兼容模式时，写入目标可能是 IDB。Linux 驱动读取的 VendorStorage 数据不能证明使用了相同的写入路径。菜单不写入厂商区，也不更改系统 MAC。

首次联网前先隔离其他刚刷好、可能重号的设备。同网段的重复 MAC 会导致连接异常，借用其他已登记 MAC 还有误认领风险。不要克隆已激活的系统镜像。

1. 选 2 查看当前有线 MAC、设备树 SN 和可读取的厂商区值。缺少 `/dev/vendor_storage` 时会显示不可读。设备树序列号可能有独立来源，不能单凭它判断写号失败。
2. 选 3 查看驱动永久地址、网口设备树地址、NetworkManager 当前连接的克隆设置，以及常见启动文件中的固定地址线索。输入原工具回读的 LAN MAC，比对实际使用的地址。永久地址是驱动报告值，系统配置线索也未必生效。单机检查无法证明全网唯一。
3. 完全断电重启，再核对实际 MAC 和主路由 DHCP 租约。若每台回读值不同而实际 MAC 相同，先检查镜像是否覆盖网口地址。不要急着重复写号或修改已激活设备。可先备份并修正母镜像里明确覆盖 MAC 的配置，再在两台样机上冷启动对照。
4. 在 Cloud 逐台预登记已核实的唯一 MAC。用向导核对实际 MAC 与预登记记录。若厂商区可读但 MAC 不同、连接使用随机地址，或安装前 SN、MAC、网口发生变化，菜单会停止预装。TY 使用 MAC 建立注册身份。系统 SN 和 TY 内部设备码分开核对。

参考 [RKDevInfoWriteTool 说明](https://community.t-firefly.com/docs/tools/production-tool/Device-Info-Write-Tool/rkdev-info-write-tool)、[Rockchip 6.1 接口](https://github.com/rockchip-linux/kernel/blob/develop-6.1/include/uapi/misc/rkflash_vendor_storage.h)、[NetworkManager 有线连接配置](https://networkmanager.dev/docs/api/latest/settings-802-3-ethernet.html)。相同内核版本的不同镜像也可能包含不同驱动。OEC 实机交付、客户现场重新认领及网络转发仍需验证。

## 发布与回退

独立仓库 `tikkacn/TY-Gateway-Releases` 只放分发文件。发布标签必须指向该仓库自己的提交。更新器从它的 `release-index` 分支读取已签名的自动更新索引。手动选择 Preview 和更改自动更新索引是两项独立操作，迁移不把 1.0.1 推给现有设备。

1. 迁移工作流 `.github/workflows/oec-r2.yml` 限定为本批 16 个版本。先用 `plan` 从独立仓库匿名下载、比对 68 个附件并验证 16 份签名。通道与安装入口由同一流程核对。该模式不会写入 R2。
2. 发布人准备仅限 `ty-gateway-releases` 桶的对象读写权限，设置源码仓库的 Actions Secrets `TY_R2_ACCESS_KEY_ID`、`TY_R2_SECRET_ACCESS_KEY`、`TY_R2_ENDPOINT`。不要在设备、公开仓库、日志或聊天中填写凭据。仅在计划通过后从源码仓库 main 手动选择 `publish`。如遇对象冲突，先确认线上内容，不要强制覆盖。
3. 发布后执行 `verify`，逐一从公开域名下载并比对 72 个对象。先确认旧设备仍可取得签名索引和更新包，再调整源码可见性。自动更新用的 stable 保持 1.0.0。仅当 R2 的 pilot 仍精确匹配已核验的 0.8.2 清单时，允许同步到原 GitHub 索引的 0.8.14。
4. R2 入口不可用时可直接用本文顶部的独立 GitHub 入口。若 R2 返回校验错误，修复或撤回损坏对象后再试，不要绕过校验。已安装的旧菜单要重新运行一次安装入口。旧签名包内置的后台更新器仍可能引用原仓库，更新菜单不会替换该二进制。要让后台也能使用独立备用源，需部署含新版更新器的后续签名包。
5. 后续新增版本需要单独更新发布目录及签名索引。请勿把这次迁移脚本当作通用发版脚本，也不要将源码仓库的历史导入分发仓库。

### 历史 Preview 构建记录

后续版本沿用三段数字标签和现有签名格式。发布前核对签名通道与 GitHub 预发布标记一致。新构建的 overlay 在 `source_sha256.bootstrap_template` 中包含安装模板摘要。对未固定摘要的安装脚本，菜单先使用内置项目公钥验证发布清单和软件包，再比对包内验签工具摘要和安装模板摘要。保持该格式时无需逐版更新菜单。历史安装器按已核验摘要识别，其内部继续验签。

以下为首次创建 Preview 的流程。已发布版本不会被该创建脚本覆盖。独立菜单使用单独的构建和发布步骤。

直接从 `main` 在 ARM64 环境构建候选包，无需切换分支。GitHub 显示名称为 `v1.0.1 Preview`，强制勾选 Pre-release 并关闭 Latest。签名清单沿用设备识别的 `pilot` 通道和三段数字版本。候选包构建工作流仅有读取权限。构建使用临时密钥检查签名格式，上传的候选压缩包不含任何签名私钥或测试签名。管理员在原签名主机用 Python 3.9+ 和 OpenSSL 3 执行以下命令，三个参数均取自同一次成功的工作流。

```bash
python3 -I scripts/publish-oec-pilot.py ARTIFACT_ID ZIP_SHA256 COMMIT_SHA
```

使用本机已有的 Ed25519 PKCS#8 私钥路径，文件权限应为 0600 或 0400。脚本读取 `TY_SIGNING_KEY` 或在终端询问路径。GitHub 使用当前主机的 `GH_TOKEN`、`GITHUB_TOKEN`、已登录的 gh 或本机终端隐藏输入。仓库权限需要 Actions 读取和 Contents 写入。私钥和令牌均不得上传至 GitHub 仓库、构建产物或聊天。

脚本核对工作流、提交、压缩包摘要和文件清单，在本机签名并用原项目公钥验签。它只创建 v1.0.1 预发布，六个资产在草稿阶段逐项核对摘要，禁止覆盖同名标签。若失败先检查草稿和标签。已有匹配草稿可续传，不会替换冲突资产。候选包保留 30 天，过期后需要重新构建并核对新的编号、提交和摘要。

## 首次预装

在全新 ARM64 Armbian 上优先使用一键菜单。手动安装时，先下载独立仓库 v1.0.1 的六个安装文件到同一目录并核对摘要。进入该目录，只选一条执行。

```bash
sudo bash bootstrap-oec.sh --package-dir "$PWD"
sudo bash bootstrap-oec.sh --package-dir "$PWD" --dae-version 2.1.1
```

默认安装 DAE 2.1.3。两种选择都会先验证并保存两个官方 ARM64 包，初始代理开关关闭。使用 `--package-dir` 时应把同一 Release 的六个安装文件（不含菜单附件）放在一起，系统依赖仍需 apt 联网。中断后使用相同版本参数重试。安装完成后重跑 bootstrap 只重试初始化，明确要求改版本会被拒绝。

## 已安装的 1.0.0

旧版没有切换命令。确需试用时，先在设备上把本次预发布的六个安装文件（不含菜单附件）放到同一目录，再进入该目录执行以下命令。软件升级可能短暂重启管理服务，设备已有的 DAE 暂时保持原版本。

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

在原设备执行。用已安装的验签工具和项目公钥验证同一批次的两个文件，只提取封装命令，不运行安装器，不修改 DAE 或激活状态。已有设备不会自动执行此操作。

```bash
sudo bash <<'INSTALL'
set -euo pipefail
umask 077
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir "$d/cache"
for name in release.json ty-gateway-oec-overlay.tar.gz; do
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 300 \
    "https://github.com/tikkacn/TY-Gateway-Releases/releases/download/v1.0.1/$name" -o "$d/$name"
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
