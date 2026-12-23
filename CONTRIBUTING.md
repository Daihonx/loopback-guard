# 贡献指南

欢迎提交最小复现、脱敏的兼容性报告、翻译和测试。提交安全问题前请阅读 [SECURITY.md](SECURITY.md)。不收集真实订阅、账号、聊天内容、域名诊断原文或用户目录截图。

## 本地开发

使用 64 位 Python 3.11–3.14 与 Node.js 22 或 24。建议在本地虚拟环境中执行以下命令。

```powershell
python -m pip install -r requirements.txt ruff==0.12.12
ruff format .
ruff check .
node --check mihomo/guard.js
python -B -m unittest discover -s tests -v
```

- `guard.py` 提供交互和命令行入口。`loopguard/config.py` 与 `mihomo/guard.js` 分别检查和生成路由，新增配置时应同时更新两个实现及负向用例。
- `loopguard/runtime.py` 负责启动前检查和 HTTPS 诊断。测试必须替换网络传输，不要把服务请求、真实应用或提权操作放入 CI。
- `loopguard/windows.py` 负责普通权限操作。`loopguard/elevated.py` 是独立、仅使用标准库的提权边界。不要从该脚本执行任意路径、读取订阅或启动应用。
- 修改管理员脚本时先审阅完整差异并完成格式化，再以 LF 换行重新计算其 SHA-256。同步更新 `windows.py` 的 `HELPER_HASH`，把两处差异一起交给审阅者。禁止通过跳过校验修复失败。
- 每项改动请写明支持的 Windows 和内核版本、可能影响的应用、失败行为、回滚方法以及实际执行过的测试。新增目标应提供可核验的应用身份，禁止对共享运行时做全局封锁。

## 发布

1. 检查 [测试清单](docs/testing.md) 并注明未完成的实机验收。检查 `git diff --check`、`git ls-files`、提交历史与构建清单，确认没有私人信息。
2. 在 `loopguard/__init__.py` 更新版本并同步说明。审查 `tools/package.py` 中逐项列出的文件，使用 `python -B tools/package.py` 生成 `dist` 下的源码包。工具拒绝覆盖旧包，另选目录可使用 `--out`。
3. 检查脚本输出的 SHA-256，在空目录解压重跑测试。只分发已经核实的源码包。自动检查仅能发现部分明显问题，仍需人工审阅文件内容和许可证。

贡献按本项目的 [MIT 许可证](LICENSE) 发布。请只提交有权公开的内容。
