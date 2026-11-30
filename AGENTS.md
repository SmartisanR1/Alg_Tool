# AGENTS.md — CryptoKit 项目指南

> 面向 AI 编码代理的代码库导航与约定。完整功能列表、环境搭建、安全说明见 [README.md](./README.md)。

## 项目概览

**CryptoKit** 是 Go + WinUI3 (C#) 的桌面密码算法工具箱，覆盖国密（SM2/SM3/SM4/SM9/ZUC）、国际算法（AES/RSA/ECC/哈希/MAC/KDF/FPE）、后量子（ML-KEM/ML-DSA/SLH-DSA/Falcon/HQC/AIGIS）与金融密码工具。所有计算本地完成。

- **UI**：原生 WinUI3（C# / XAML），Mica 毛玻璃、系统强调色、原生标题栏。
- **引擎**：Go 独立子进程，stdio JSON-RPC 通信，纯静态、零残留。

## 常用命令

```bash
go build ./...                    # 编译全部 Go 包（crypto + engine + cmd/engine）
go vet ./...                      # 静态检查
go test ./crypto/pqc/...          # 运行 PQC 测试（全项目唯一有测试的包）
go run ./cmd/engine               # 本地跑引擎（stdin 输入 JSON 行）

# 构建 WinUI3（在 Windows 上）
.\winui3\build.ps1                # 产物 dist\winui3\
```

**版本约束**：Go 1.26、.NET 10 SDK（WinUI3 目标框架 `net10.0-windows10.0.19041.0`）。发布流程见 `.github/workflows/release.yml`（push 到 `main` 或手动触发，自动把 `v1.0.0` 标签移到最新提交并发布/更新 GitHub Release）。

## 架构总览

```
crypto/<pkg>/           # 算法实现（symmetric/asymmetric/hash/mac/kdf/gm/pqc/finance/utils）
engine/engine.go        # Engine 结构体：全部计算 API（每方法一行转发 + 分组注释）
engine/dispatch.go      # 反射式 JSON-RPC 分发器 + stdio 服务循环
cmd/engine/main.go      # 引擎进程入口（stdin/stdout 通信）
winui3/CryptoKit/       # C# WinUI3 项目
  App.xaml(.cs)         # 入口：加载设置、拉起引擎、展示主窗口
  MainWindow.xaml(.cs)  # Mica 后层 + 延伸标题栏 + NavigationView
  Services/             # ThemeService / EngineClient / AppSettings
  Controls/             # Ui（控件工厂）/ ToolView（工具页骨架）/ FormField / ResultPanel
  Catalog/              # ToolCatalog：全部引擎方法的声明式目录
  Pages/                # ToolWorkspacePage（单工具工作区）/ SettingsPage / PlaceholderPage
```

### 数据流

1. C# 页面调用 `_engine.CallAsync<T>("Method", args)`（`Services/EngineClient.cs`）。
2. EngineClient 向引擎进程 stdin 写入一行 JSON-RPC，从 stdout 读回结果。
3. Go 端 `dispatch.go` 按方法名反射调用 `Engine` 的对应方法 → `crypto/<pkg>` 实现。
4. 结果结构体（如 `CryptoResult`）序列化回 C#，读 `Success/Data/Error/Extra`。

## Go 引擎约定（新增/修改算法必读）

- **结果类型**：多数算法返回 `symmetric.CryptoResult{Success, Data, Error, Extra}`；密钥生成返回 `asymmetric.KeyPairResult` / `gm.SM2KeyResult` / `pqc.PQCKeyResult`；工具类返回 `utils.ToolResult{Success, Data, Error}`；finance 有各自结果类型。
- **错误处理**：**不返回 Go error**。失败写结果结构体 `Error` 字段（**中文消息**，格式 `"前缀: " + err.Error()`），`Success: false`。
- **输入/输出**：请求结构体字段全为 `string`（hex/PEM），内部 `hex.DecodeString`；输出统一大写 hex（`hexUpper`）。IV/Nonce 留空自动生成并回填 `Extra`。
- **每包复制一份 `hex.go`**：`hexUpper(b []byte) string` 无法跨包共享，8 个算法包各一份逐字相同副本（finance 内联在 `finance.go`）。新增算法包复制此惯例。
- **引擎薄封装**：`engine/engine.go` 的 `Engine` 方法每行只转发到 `crypto/<pkg>`，带 `// ====` 分组注释。**新增 API 三步**：① 在 `crypto/<pkg>` 实现；② 在 `engine/engine.go` 加一行 `Engine` 转发方法；③ C# 端 `CallAsync<T>("方法名", args)` 调用即可（反射分发，无需注册表）。
- **随机源**：统一 `github.com/emmansun/gmsm/rand` 的 `rand.Reader`（非 `crypto/rand`）。
- **tag 拆分**：`pqc_stub.go`（`//go:build !oqs`）默认纯 Go 实现，`-tags oqs` 可裁剪。
- **已知近似实现**（注释已明示，非 bug）：AES-CCM 用 GCM 近似；Argon2d 用 Argon2i 近似；`SM2KeyAgreement` 只返回协议流程占位文本。
- **PQC 测试**：`crypto/pqc/*_test.go`，向量在 `crypto/pqc/testdata/`，命名 `TestXxxKAT` / `TestXxxSelfConsistency` / `TestXxxParamSet`。

## 引擎 JSON-RPC 协议

```
请求   {"id":1,"method":"Hash","params":[{"algorithm":"SHA256","data":"48656c6c6f"}]}
成功   {"id":1,"result":{"success":true,"data":"185F8DB3...","error":"","extra":""}}
失败   {"id":1,"error":"unknown method: \"X\""}
```

- `params` 恒为数组，元素与 Go 方法形参一一对应（单参 `[obj]`、双参 `[a,b]`、无参 `[]`）。
- 引擎 `stdout` 只输出 JSON 行，**禁止**向 stdout 打印任何日志（会污染协议）。

## C# WinUI3 约定（新增页面必读）

- **声明式工具目录**：单步引擎方法不要另写 XAML 页面，在 `winui3/CryptoKit/Catalog/ToolCatalog.cs` 用 `O/P/N(...)` 登记 `ToolSpec`，由 `Controls/ToolView.cs` + `ResultPanel.cs` 通用渲染。方法名必须与 `engine/engine.go` 完全一致。
- **覆盖率护栏**：新增/删除引擎方法后运行 `python3 winui3/tools/check_coverage.py`（CI 用 `python`），并用 `--matrix winui3/FEATURE_MATRIX.md` 重新生成矩阵。内部辅助方法需加入脚本的 `INTERNAL` 集合并写明理由。
- **导航与页面缓存**：`MainWindow` 按 `ToolCatalog.Groups` 生成导航项，页面实例按 Tag 缓存在 `_pages`；新增分组只需改 Catalog，不要改 XAML 菜单。
- **视觉基线**：`App.xaml` 里的 `Ck*` 样式是唯一设计来源（Fluent CardBackground/CardStroke + 主题色，圆角 4/6，字号 26/15/14/13/12/11）。**不要在代码里写死颜色**——写死会在深色模式下失效；新增控件走 `Controls/Ui.cs` 的工厂方法（`Card` / `Row` / `Inset` / `Chip` / `PageHeader` / `SettingRow`）。
- **表单排版与显隐**：`FieldSpec` 支持 `.In("连接")` 分组与 `.ShowWhen("transport","tls","tlcp")` 条件显示（例：报文以 plain 发送时不显示证书参数）。布局由 `ToolView` 统一渲染，短控件左标签右控件、长控件（Hex/多行/文件）占满整行。
- **密钥流程（重要）**：每个算法只保留一个密钥生成入口，统一用裸 Hex / DER Hex 贯穿加解密与签名验签，**不再单独暴露 PEM 生成工具**（PEM 版引擎方法保留，加入 `check_coverage.py` 的 `INTERNAL`）。密钥生成工具用 `.Result("privHex","pubHex")`（RSA/ECC）或 `.Result("rawPriv","rawPub")`（SM2）限定结果只显示可直接复制的一对密钥；字段文案统一写「公钥（Hex）/ 私钥（Hex）」并提示从生成结果复制。`ToolFlows` 负责把结果带入加解密/签名工具，`ToolView.Aliases` 需认识 `rawPriv`/`rawPub` 才能正确回填。
- **请求/结果字段名**：与 Go 端 JSON tag 完全一致；结果由 `ResultPanel` 直接按 JSON 字段渲染，不为每个结果结构体建 C# 模型（字段中文名在 `ResultPanel.Labels` 里补）。
- **文件选择**：用 WinUI3 原生 `FileOpenPicker` / `FileSavePicker`（**不再经 Go**），拿到路径后传给引擎的文件类方法。
- **主题/强调色**：无需手动处理——WinUI3 的 Fluent 2 资源自动跟随系统深浅色与强调色；三态主题切换见 `Services/ThemeService.cs` + `MainWindow.OnThemeClick`。
- **新增页面**：先考虑用 Catalog 登记即可（自动出现在导航里）。确需独立页面时，在 `MainWindow.CreatePage` 的 switch 里映射 Tag，并在 `BuildNavigation` 里加菜单项。

## 构建/打包注意

- **WinUI3 需显式平台**：`dotnet publish` 带 `-p:Platform=x64`（或 x86/ARM64），`build.ps1` 已自动映射；框架依赖 WinAppSDK 由引导器自动初始化（运行时一次安装）。
- **零残留**：引擎纯静态不落盘；主窗口关闭时 `EngineClient.Dispose()` 结束子进程；设置写 exe 同目录 `settings.json`（只读时回退 `%LOCALAPPDATA%`）。
- 产物 `dist\winui3\` 整目录复制即可运行，无 MSIX、无 WebView2。

## 相关文档（链接，勿重复）

- 功能列表 / 环境搭建 / 安全说明：**[README.md](./README.md)**
- 构建与引擎协议细节：**[winui3/BUILD.md](./winui3/BUILD.md)**
