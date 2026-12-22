# Mihomo Connection Guard · 连接阻断器

**在 Windows 托盘查看哪些连接被 Mihomo 拒绝，按应用或目标临时放行，用完随时撤销。**

[下载 Windows x64 便携版](https://github.com/funthrive/mihomo-connection-guard/releases/latest/download/Mihomo-Connection-Guard-win-x64.zip) · [版本与校验值](https://github.com/funthrive/mihomo-connection-guard/releases/latest) · [接入示例](example.yaml) · [反馈问题](https://github.com/funthrive/mihomo-connection-guard/issues)

## 只看系统连接，无需 Mihomo

解压后可双击 **Monitor.cmd**，或运行 `connection_prompt.exe --monitor`。只读窗口列出 TCP 连接和 UDP 本地绑定，支持按程序名、端口、地址和 PID 搜索。它不会改动路由或防火墙，不需要管理员权限，也不会加载订阅、许可目录或注册托盘。关闭窗口即退出。Windows 连接表可能遗漏短连接或受保护进程，无法单凭它判断出口和最终网站。

## 需要阻断和放行

适合已经在使用 **Mihomo 规则模式和 TUN** 的用户。非官方外置插件，简体中文界面，原生 Win32。便携版无需 Python、编译器或更换内核。只管理经过 Mihomo 且命中指定兜底规则的连接。

> [!IMPORTANT]
> **首次使用阻断功能需要调整规则。** 未命中前序规则的连接会被拒绝。如果你希望陌生流量默认照常联网，请保留原配置。先备份并在副本上试用，远程维护时尤其要避免把自己断开。仅退出插件不会解除 Mihomo 的兜底拒绝。

## 从这里开始

| 你的情况 | 下一步 |
| --- | --- |
| 第一次使用，已有可编辑的配置 | 从第 1 步开始 |
| 已配置过，换电脑或更新程序 | 解压新版，直接做第 3 步。旧版运行时先从托盘正常退出 |
| 客户端只允许导入订阅 | 先确认它能持久合并自定义规则、开放本机控制器，并可读取最终配置。缺少这些能力时暂不适用 |
| 想自己编译 | 见文末「从源码构建」 |

### 1. 下载并找到配置目录

下载上方 **win-x64.zip**，完整解压到个人目录。请勿下载 GitHub 自动生成的 Source code 包来找 exe。便携程序未做代码签名，运行前可用 PowerShell 核对下载文件与发布页的 SHA-256。

~~~powershell
Get-FileHash .\Mihomo-Connection-Guard-win-x64.zip -Algorithm SHA256
~~~

找到客户端**实际加载的** config.yaml 所在目录。FlClash 可先在资源管理器地址栏输入 %APPDATA%\com.follow\clash。独立内核请确认配置和规则集的工作目录一致。配置文件名和下面的组名需要完全一致。

### 2. 合并配置，保留原有节点和分流

打开便携包中的 [example.yaml](example.yaml) 对照编辑。**它是合并片段，不能直接当订阅导入。** 同名顶层键只保留一份，列表追加条目，保留原有节点、DNS、TUN 参数和业务规则。若客户端自动生成配置，请在覆写或合并功能中保存，刷新订阅后再检查。

1. 开启规则模式、TUN、info 日志和 always 进程识别。控制器使用 127.0.0.1:9090。保留自己的 secret，若尚未设置，请在本机设置随机密钥并同步到客户端。不要把控制器开放到局域网。
2. 在 proxy-groups 加入示例中的 ASK-UNKNOWN，固定选择 REJECT。另需名为 **Select** 的代理组。如果已有代理组叫「节点选择」，可增加下列别名，把示例中的名称替换为你的组名。确认最终选中可用代理。

   ~~~yaml
   - name: Select
     type: select
     proxies: ["节点选择"]
   ~~~
3. 在 rule-providers 加入三个文件提供器。另需名为 **cncidr** 的国内 IP 规则集。如果没有，可下载 [MetaCubeX 的 cn.yaml](https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.yaml)，保存为 ruleset/cncidr.yaml，之后自行更新。下方是已有本地 YAML 网段文件的写法。文件须含 payload 网段列表，不能直接把二进制 mrs 改名为 yaml。

   ~~~yaml
   cncidr:
     type: file
     behavior: ipcidr
     format: yaml
     path: ./ruleset/cncidr.yaml
   ~~~
4. 在 config.yaml 同级创建 ruleset 文件夹。便携包中有 starter 文件夹，首次接入可从中复制以下三个文件到 ruleset。已有同名文件时请先停下核实用途，升级时不要覆盖。也可手动新建 user-direct.yaml、user-proxy.yaml、app-exempt.yaml，每份仅写一行如下内容。**程序会重写这三个文件**，不要复用已有业务规则文件。cncidr 由你单独维护。

   ~~~yaml
   payload: []
   ~~~
5. 按示例排列 rules。必须阻断的规则放最前，接着是两条手动许可，再放自己的普通分流。用示例末尾三条替换原来的 MATCH 兜底。保留两空格缩进和多行列表。保存后让客户端加载这份配置，加载失败立即恢复备份。

更多格式说明见 Mihomo 的[规则集合](https://wiki.metacubex.one/config/rule-providers/)和[路由规则](https://wiki.metacubex.one/config/rules/)。

### 3. 检查并打开

- **默认 FlClash 目录**：双击 Check.cmd。
- **其他目录**：把包含 config.yaml 的文件夹拖到 Check.cmd 上。以后也用这个入口，避免直接启动 exe 读到默认配置。
- 看到 config OK、route OK、core OK 后，按 Y 打开，按 N 仅检查。检查阶段只读配置和控制器并短暂连接日志，不改规则。代理警告表示当前只能添加直连许可。
- 首次打开点击「启用许可控制」。若按钮显示「暂停许可控制」，说明已经开启。关闭窗口后从系统托盘重新打开。

### 4. 试一次放行与撤销

找一个已受影响且你确认可信的应用，重试一次，回到「最近阻断」核对最新时间、应用和目标。同一主机的多条连接可在下方单击切换端口和协议。先选「仅此应用」「仅当前」和「30 分钟」，再点「直连」或「代理」。**回原应用重试**，确认功能恢复。再到「连接许可」撤销测试许可。已失败的请求不会自动重放。

| 操作 | 影响 |
| --- | --- |
| 行内快捷按钮 | 仅限已核实程序和单一端点，固定 30 分钟，不继承下方的长期、所有应用或父域设置。多端口记录请在下方选择。 |
| 临时 / 长期 | 界面记住上次手选的时长。临时 30 分钟，正常退出也会收回。长期偏好下次启用时重新核验 |
| Ctrl+D / Ctrl+P | 在最近阻断列表对已核实应用临时直连 / 代理，仅用于精确目标 |
| 上级域名 | 点父域按钮选择上级域名，或选「当前及子域」。左右箭头切换多级父域，详情会显示实际范围。保留端口和协议。例如选择 example.org 会连带其他子站。IP 没有此选项 |
| 可选程序 | 只有进程名时，核对路径后可以手动选择唯一候选。点击时再次验证文件指纹。候选仅表示你指定的程序，无法证明旧连接的归属 |
| 线索或未识别 | TCP 可点「重新识别」，15 秒内重试。进程名不能证明身份。仍不明时可按目标允许所有应用，注意共享 IP 影响范围 |
| 应用设置 → 不参与阻断 | 保留前序分流。剩余连接按 cncidr 直连，其余由 Select 处理 |

## 识别与占用

托盘运行时优先核对已有许可、被阻断程序和可能的同一应用副本。打开「应用设置」后按批次核对其他运行中的程序。仅凭进程名不能自动放行，路径或指纹不符时需重新选择。系统连接仅在查看期间刷新，最多显示 1024 项，不写入阻断历史。

## 遇到问题

| 现象 | 检查与恢复 |
| --- | --- |
| 找不到 config.yaml | 拖入文件夹而非文件，确认文件不是 config.yaml.txt |
| configuration_not_reviewed_fail_closed | 检查 ruleset 目录、三份路径、缩进、重复顶层键、规则顺序。检查器只支持示例格式的子集 |
| controller_reachable 为 False | 核对内核是否运行、端口、密钥和实际加载的配置 |
| unknown_reject 或 final_rule_unknown 为 False | 确认 ASK-UNKNOWN 选择 REJECT，最后一条为 MATCH,ASK-UNKNOWN，前面没有其他 MATCH |
| manual_providers_loaded 或 application_rules_bound 为 False | 检查三份文件是否已加载、cncidr 名称和最后三条规则。移除冲突的旧 app-direct / app-proxy 提供器前先备份 |
| 显示代理不可用 | 检查 Select 的最终节点。DIRECT、REJECT、部分负载均衡或无法核实的节点不会启用代理按钮 |
| 没有记录或放行无效 | 确认日志已连通，连接确实经过 TUN 并命中 ASK-UNKNOWN[REJECT]。前序拒绝不会出现在这里。检查是否另有域名、端口或 UDP 被拒绝 |
| 更新订阅后失效 | 检查最终生成的配置是否仍保留合并项，再运行 Check.cmd |

**恢复原网络**：从托盘选择「收回许可并退出」，在客户端恢复原配置并重新加载，确认原兜底规则已恢复。若程序异常退出，先恢复配置并核实规则集状态。运行记录及长期偏好保存在 %LOCALAPPDATA%\MihomoConnectionGuard，卸载时按需保留。

反馈时请提供 Windows、客户端及内核版本、具体失败步骤和失败检查项。不要上传订阅、密钥、完整配置、运行目录或包含个人路径和访问记录的截图。

## 从源码构建

安装 Python 3.10+ 和 [MSYS2](https://www.msys2.org/)，默认路径 C:\msys64。在 UCRT64 终端安装工具链。

~~~sh
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-binutils
~~~

在仓库根目录打开 PowerShell。构建完成后从第 2 步接入，Check.cmd 和 exe 应位于同一目录。

~~~powershell
python build.py --test --out build-tests
.\build-tests\guard-tests.exe
python build.py
Copy-Item .\Check.cmd, .\Monitor.cmd .\build\
~~~

便携包对应源码见 [GitHub 版本页](https://github.com/funthrive/mihomo-connection-guard/releases)。公开版仅接受界面许可操作。cJSON 许可见 [vendor/LICENSE](vendor/LICENSE)。[Public Suffix List](https://publicsuffix.org/list/) 快照和生成表采用 MPL-2.0，更新快照后运行 python generate_suffixes.py 并重新构建。
