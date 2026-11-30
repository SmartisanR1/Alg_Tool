# CryptoKit WinUI3 构建脚本（在 Windows 上运行）
# 产物：dist/winui3/ 目录，含 CryptoKit.exe、Windows App SDK 原生运行时 DLL、
#       resources.pri 与 CryptoKitEngine.exe + README.txt。
#       整目录复制即可运行（绿色便携，无安装、无 MSIX、无 WebView2）。
#
# 注意：不要启用 PublishSingleFile。WinUI3 自包含 + 单文件发布存在已知 bug，
#       应用启动后不显示窗口（microsoft/WindowsAppSDK#6248），且官方指南要求
#       WinUI3 原生运行时必须保留为独立文件，采用目录级 xcopy 部署。
#
# 用法：
#   .\winui3\build.ps1                          # 默认 win-x64，免安装便携版
#   .\winui3\build.ps1 -Runtime win-arm64       # ARM64
#   .\winui3\build.ps1 -SelfContainedDotNet     # 兼容旧参数；便携版始终自包含
param(
    [string]$Runtime = "win-x64",
    [string]$Configuration = "Release",
    [switch]$SelfContainedDotNet
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot          # 仓库根目录
$out = Join-Path $root "dist\winui3"

if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw "未找到 go，请先安装 Go 1.26+" }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw "未找到 dotnet，请先安装 .NET 10 SDK" }

# 不能在旧目录上叠加发布：否则上一次发布留下的 DLL 会破坏“两个可执行文件”的便携交付。
if (Test-Path $out) { Remove-Item -Recurse -Force -Path $out }
New-Item -ItemType Directory -Force -Path $out | Out-Null

# 1. 编译 C# WinUI3 前端
Write-Host "==> 编译 C# WinUI3 ($Runtime) ..."
$proj = Join-Path $PSScriptRoot "CryptoKit\CryptoKit.csproj"
# 原生 WinUI3 需显式平台（非 AnyCPU），须由 Runtime 映射出 Platform
$platform = if ($Runtime -like "*arm64*") { "ARM64" } elseif ($Runtime -like "*x86*") { "x86" } else { "x64" }
dotnet publish $proj -c $Configuration -r $Runtime "-p:Platform=$platform" --self-contained true -o $out
if ($LASTEXITCODE -ne 0) { throw "dotnet publish 失败" }

# Windows App SDK 会附带十几种语言的资源目录。本工具只需中英文，
# 按 BCP-47 目录名过滤，保留 en/en-US/zh-Hans/zh-CN，其余删除。
Get-ChildItem -Path $out -Directory | Where-Object {
    $_.Name -match '^[a-z]{2}(-[A-Za-z]+)?$' -and $_.Name -notin @('en', 'en-US', 'zh-Hans', 'zh-CN')
} | Remove-Item -Recurse -Force

# 2. 编译 Go 密码引擎（纯静态，无 cgo，无运行时依赖），放到独立 engine/ 子目录
Write-Host "==> 编译 Go 密码引擎 ($Runtime) ..."
$engineDir = Join-Path $out "engine"
New-Item -ItemType Directory -Force -Path $engineDir | Out-Null
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = if ($Runtime -like "*arm64*") { "arm64" } elseif ($Runtime -like "*x86*") { "386" } else { "amd64" }
Push-Location $root
& go build -trimpath -ldflags "-s -w" -o (Join-Path $engineDir "CryptoKitEngine.exe") ./cmd/engine
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "go build 失败" }
Pop-Location

@"
CryptoKit 便携版 —— 文件说明
========================================

CryptoKit.exe            主程序，双击启动
engine\                  本地密码引擎目录
  CryptoKitEngine.exe    纯静态 Go 引擎，随主程序自动拉起/退出
*.dll / *.pri            .NET 与 Windows App SDK 原生运行时（必需，勿删）
en-US\ / zh-Hans\        中英文资源目录（其它语言已裁剪）

注意：
1. 运行时 DLL 必须与 CryptoKit.exe 保持在同一目录，这是 Windows App SDK
   自包含部署的硬性要求，不能把它们移到子目录，否则程序无法启动。
2. 请勿单独移动或删除上述文件；复制整个目录到任意位置即可使用。
3. 程序不写临时文件；设置保存在同目录 settings.json（只读目录时回退到
   %LOCALAPPDATA%\CryptoKit）。
"@ | Set-Content -Path (Join-Path $out "README.txt") -Encoding utf8

Write-Host "==> 完成！产物目录: $out"
Write-Host "    复制整个目录后双击 CryptoKit.exe 即可运行；文件用途见 README.txt。"
