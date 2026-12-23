# Loopback Guard

Windows 11 上为 Claude 桌面版等指定程序设置专用代理出口。代理失效时，目标是让受保护程序断网，避免回退到本机公网直连。

[English](README.en.md) · [安装、更新和卸载](docs/setup.md) · [安全边界](SECURITY.md) · [测试与贡献](CONTRIBUTING.md)

> **0.1.0 技术预览**　系统限制会持久生效。请先在隔离的 Windows 测试机上验证，不要在使用中的防护方案上叠加安装。没有任何一次出口测试可以证明今后绝不会泄露 IP。

## 它怎样工作

```mermaid
flowchart TD
    A["选定的应用"] --> B{"Windows 过滤规则"}
    B -->|"其他 IPv4、端口、UDP 或 IPv6"| C["阻断"]
    B -->|"本机专用 TCP 端口"| D["Mihomo 专用监听器"]
    D --> E{"固定出口可用"}
    E -->|"是"| F["经指定节点访问服务"]
    E -->|"否"| C
```

- Windows Filtering Platform 按程序路径和可用的应用包身份阻断连接，只给指定应用留下 `127.0.0.1:17897` 的 TCP 路径。Windows Defender 防火墙另行阻止非回环出站流量。
- Mihomo 的 HTTP 监听器绑定单一策略组，缺少可信候选时生成 `REJECT`。可选的前置代理组只接受静态列出的节点。脚本还会添加进程和域名规则。
- 安全启动会检查规则、程序标识、监听端口和内核文件哈希，再通过专用端口发出三次 HTTPS 诊断请求。任一结果未知或与预期不符就停止启动。桌面应用启动后还会对当前 TCP 连接采样。

## 支持的目标

| 命令参数 | 可识别的安装方式 | 启动方式 |
| --- | --- | --- |
| `claude` | Windows 应用包中的 Claude 桌面版 | 开始菜单搜索 `Loopback Guard - Claude` |
| `chatgpt` | 已识别的 ChatGPT 桌面应用包 | 开始菜单搜索 `Loopback Guard - ChatGPT` |
| `claude-code` | `%USERPROFILE%\.local\bin\claude.exe` 的独立、非符号链接程序 | 在项目目录执行 `py -3 guard.py launch claude-code` |
| `codex` | `%USERPROFILE%\.local\bin\codex.exe` 的独立、非符号链接程序 | 在项目目录执行 `py -3 guard.py launch codex` |

默认只选 `claude`。**桌面版和独立 CLI 要分别安装规则。** 目标匹配失败会停止，不会自动保护其他版本、浏览器、共享 Node、WSL、插件或任意子进程。应用包身份和清单匹配条件见 [elevated.py](loopguard/elevated.py)。

## 从零开始

准备 Windows 11 x64、Python 3.11–3.14 x64、已能运行 TUN 的 Clash Verge Rev 和受信的 Mihomo 内核。还需要一个已配置的固定出口节点及其已知公网 IP。此仓库不提供代理服务、订阅或密钥。

1. 退出目标应用，备份 Clash 配置及扩展脚本。解压到仅受信用户可写的固定本地目录。用**普通权限**打开该目录的终端。
2. 执行以下命令安装依赖，并生成本地配置。也可在安装依赖后双击 `Guard.cmd` 使用中文菜单。

   ```powershell
   py -3 -m pip install -r requirements.txt
   py -3 guard.py init
   ```

3. 打开 `%LOCALAPPDATA%\LoopbackGuard\guard.generated.js`。将全文放到当前 Clash 配置最后执行的扩展脚本中，只应用一次。使用规则模式，启用 TUN 和严格路由，关闭局域网共享与 IPv6。若有原脚本，请按[配置指南](docs/setup.md)合并。不要直接粘贴仓库里的空模板。
4. 保持 Clash 运行。按顺序执行以下命令，每项成功后再继续。`doctor` 只读且不访问公网。`install` 要求输入 `INSTALL` 并确认同一账号的 UAC。`verify` 复核规则。`probe` 才会访问诊断域名。

   ```powershell
   py -3 guard.py doctor claude
   py -3 guard.py install claude
   py -3 guard.py verify claude
   py -3 guard.py probe claude
   ```

5. 以后从 `Loopback Guard - Claude` 启动，或运行 `py -3 guard.py launch claude`。该入口每次都会重新核验。原图标不执行启动前检查。启动后可在另一终端运行 `py -3 guard.py observe claude` 采样。

**若任何步骤失败，保持目标程序关闭。** 安装中断可能留下阻断规则。启动后的观察失败不会代替你关闭已启动的应用。不要为了排错关闭防火墙或放开普通代理端口。

## 卸载

完全退出对应程序。对每个安装过的目标分别执行 `py -3 guard.py remove claude`，按提示输入 `REMOVE`。然后移除扩展脚本，恢复事先备份的 Clash 设置。系统规则与文件是分开的，直接删除目录无法撤销规则。

## 使用前须知

- 扩展脚本会影响整个配置的 TUN、DNS、IPv6、局域网共享、相关域名和被引用的节点。浏览器自身设置不变，浏览器访问这些域名时也可能受分流影响。
- Windows 规则也可能影响同一台电脑的其他用户。语音、局域网通信、登录回调或开发工具可能失效。
- 固定出口、代理服务、DNS 引导、同机软件与控制接口都需要信任。请先阅读[安全边界和故障情形](SECURITY.md)。更新订阅、内核或应用后重新核验。
- 发布包只包含源码、示例、文档和测试。个人配置保存在仓库外，禁止把生成脚本、实际 YAML、账号或诊断原文提交到公开仓库。

## 验证与授权

运行 `py -3 -B -m unittest discover -s tests -v` 执行离线测试，需安装 Node.js。另有[本地故障实验和人工验收清单](docs/testing.md)。本项目独立开发，与相关应用厂商和代理项目没有隶属关系。源代码按 [MIT](LICENSE) 授权。
