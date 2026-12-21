# Mihomo Connection Guard · 连接阻断器

Windows x64 上的非官方 Mihomo 外置插件。原生 C / Win32 托盘程序，通过本机控制器读取拒绝日志、更新独立规则集。无需修改内核。

## 使用场景

未知连接由 Mihomo 末尾规则拒绝。应用加载失败时，打开托盘按时间、进程和目标定位，选择临时（30 分钟）或长期直连 / 代理，然后在原应用重试。

- 默认仅当前目标。下拉菜单可选上级域名及其子域，保留端口和协议。上级域会覆盖其他子站，请先确认范围。
- “仅此应用”核实程序路径和文件身份。Ctrl+D / Ctrl+P 为已核实应用临时直连 / 代理。未识别的 TCP 可点击“重新识别”，在 15 秒内重试。
- “所有应用”允许任意进程访问所选目标。进程名线索不能证明身份，共享 IP 可能承载多个网站。
- 在“连接许可”撤销。应用豁免仅作用于剩余未知连接，按 cncidr 和 Select 规则处理。

## 接入

先备份配置，用独立配置试用。兜底拒绝会阻断所有未命中前序规则的流量。仅处理经过 Mihomo 的连接。

1. 需要 Windows x64、运行中的 Mihomo、规则模式、TUN、进程识别 always 和 info 日志。控制器绑定 127.0.0.1:9090，请自行设置随机 secret。
2. 合并 [example.yaml](example.yaml)，保留自己的代理组 Select 和国内 IP 规则集 cncidr。示例是片段，不能覆盖原配置。保留最后三条顺序，去掉提前匹配的兜底 MATCH。配置检查器只支持示例的缩进和多行格式。使用配置生成器时请确保刷新后仍保留这些规则。
3. 在配置目录 ruleset 下新建 user-direct.yaml、user-proxy.yaml、app-exempt.yaml，各写一行 "payload: []"（不含引号）。三个文件由本插件独占写入，原内容可能被覆盖。用客户端加载配置。
4. 运行下方检查。默认读取 %APPDATA%\com.follow\clash 下的 config.yaml，也可指定 MIHOMO_HOME 为已加载的配置目录。
5. 检查 reviewed 和 core_health.healthy 为 true 后启动，点击“启用许可控制”。首次试用建议用临时精确许可验证。退出会撤回许可并可能中断相关连接，长期偏好在下次启用时重新核验。异常退出后请查看三个规则集和控制器状态。

## 构建和运行

Python 3.10+、MSYS2 UCRT64 GCC 和 windres（默认 C:\msys64\ucrt64\bin）。PowerShell 命令如下。

~~~powershell
python build.py --test --out build-tests
.\build-tests\guard-tests.exe
python build.py
$env:MIHOMO_HOME = 'C:\path\to\mihomo'
.\build\connection_prompt.exe --inspect-config | Out-Host
.\build\connection_prompt.exe --inspect-route | Out-Host
.\build\connection_prompt.exe --show
~~~

状态默认保存在 %LOCALAPPDATA%\MihomoConnectionGuard，包含目标、进程路径和许可，请勿公开。使用普通用户权限运行。公开版只接收界面许可操作。短连接和多个程序共享端点时可能无法识别进程。

## 依赖

- cJSON 许可见 [vendor/LICENSE](vendor/LICENSE)。
- [Public Suffix List](https://publicsuffix.org/list/) 快照与生成的 src/suffixes.inc 使用 MPL-2.0。替换本地快照后运行 python generate_suffixes.py 并重新构建。
