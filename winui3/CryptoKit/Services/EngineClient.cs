using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace CryptoKit.Services;

/// <summary>
/// 密码引擎客户端：拉起 CryptoKitEngine.exe 子进程，通过 stdin/stdout
/// 用「每行一条 JSON-RPC」协议通信。引擎为无状态纯计算进程，不落盘、
/// 不创建临时目录；本类 Dispose 时结束子进程，保证零残留。
///
/// 协议（与 Go 端 engine/dispatch.go 对应）：
///   请求  {"id":1,"method":"Hash","params":[{"algorithm":"SHA256","data":"..."}]}
///   成功  {"id":1,"result":{...}}
///   失败  {"id":1,"error":"..."}
/// </summary>
public sealed class EngineClient : IDisposable
{
    private const string EngineExe = "CryptoKitEngine.exe";

    /// <summary>普通算法调用的默认超时。</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    private Process? _process;
    private StreamWriter? _stdin;
    private readonly object _startLock = new();
    private readonly object _writeLock = new();
    private long _nextId;
    private bool _disposed;

    private readonly ConcurrentDictionary<long, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly Queue<EngineCallLog> _log = new();
    private const int MaxLogEntries = 200;

    /// <summary>引擎进程意外退出时触发（参数为中文提示）。</summary>
    public event EventHandler<string>? Crashed;

    /// <summary>每次调用结束后触发，供设置页展示调用日志。</summary>
    public event Action<EngineCallLog>? CallLogged;

    public bool IsRunning => _process is { HasExited: false };

    /// <summary>启动引擎子进程。引擎必须与本程序位于同一目录。</summary>
    public void Start()
    {
        lock (_startLock)
            StartCore();
    }

    private void StartCore()
    {
        if (IsRunning) return;

        var exe = ResolveEnginePath();
        if (!File.Exists(exe))
            throw new FileNotFoundException($"未找到密码引擎 {EngineExe}，请确认与主程序放在同一目录。", exe);

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            // 关键：.NET 默认用系统 ANSI 代码页（中文 Windows 为 GBK）读写子进程管道，
            // 而 Go 引擎输出 UTF-8，中文错误/结果会乱码。必须显式指定无 BOM 的 UTF-8。
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };

        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.Exited += (_, __) => OnProcessExited(proc);

        if (!proc.Start())
            throw new InvalidOperationException("无法启动密码引擎进程。");

        _process = proc;
        _stdin = proc.StandardInput;
        _disposed = false;

        // 读取响应循环 + stderr 排空（防止缓冲区填满导致死锁）
        _ = Task.Run(() => ReadLoopAsync(proc));
        _ = Task.Run(() => DrainStderrAsync(proc));
    }

    /// <summary>重启引擎（崩溃恢复）。</summary>
    public void Restart()
    {
        StopProcess();
        Start();
    }

    /// <summary>
    /// 解析引擎可执行文件路径。依次尝试：应用基目录（AppContext.BaseDirectory）、
    /// 真实 exe 所在目录（Environment.ProcessPath，单文件/自解压模式下基目录可能
    /// 指向临时解压区）、当前工作目录。取第一个实际存在的路径。
    /// </summary>
    private static string ResolveEnginePath()
    {
        var bases = new[]
        {
            AppContext.BaseDirectory,
            Path.GetDirectoryName(Environment.ProcessPath) ?? string.Empty,
            Environment.CurrentDirectory,
        };

        // 兼容两种布局：新版把引擎放在 engine/ 子目录，旧版与主程序同目录。
        foreach (var dir in bases)
        {
            if (string.IsNullOrEmpty(dir)) continue;
            foreach (var exe in new[]
                     {
                         Path.Combine(dir, "engine", EngineExe),
                         Path.Combine(dir, EngineExe),
                     })
            {
                if (File.Exists(exe)) return exe;
            }
        }

        return Path.Combine(AppContext.BaseDirectory, "engine", EngineExe);
    }

    /// <summary>调用引擎方法，返回 result 的原始 JSON 元素（默认 60 秒超时）。</summary>
    public Task<JsonElement> CallAsync(string method, params object?[] args)
        => CallRawAsync(method, DefaultTimeout, args);

    /// <summary>带超时调用引擎方法。</summary>
    public async Task<JsonElement> CallRawAsync(string method, TimeSpan timeout, params object?[] args)
    {
        EnsureStarted();

        var id = Interlocked.Increment(ref _nextId);
        var tcs = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;

        var sw = Stopwatch.StartNew();
        try
        {
            var payload = JsonSerializer.Serialize(new { id, method, @params = args });
            lock (_writeLock)
            {
                if (_stdin is null)
                    throw new EngineException("密码引擎的输入通道已关闭。");
                _stdin.WriteLine(payload);
                _stdin.Flush();
            }

            var result = await tcs.Task.WaitAsync(timeout).ConfigureAwait(false);
            Record(method, sw.ElapsedMilliseconds, true, "");
            return result;
        }
        catch (TimeoutException)
        {
            _pending.TryRemove(id, out _);
            var message = $"调用 {method} 超时（{timeout.TotalSeconds:0} 秒）。若是后量子或性能测试，请适当增大超时。";
            Record(method, sw.ElapsedMilliseconds, false, "超时");
            throw new TimeoutException(message);
        }
        catch (Exception ex)
        {
            _pending.TryRemove(id, out _);
            Record(method, sw.ElapsedMilliseconds, false, ex.Message);
            throw;
        }
    }

    /// <summary>调用引擎方法并反序列化为指定结果类型。</summary>
    /// <remarks>
    /// Go 端输出 camelCase JSON（success/privateKey/...），C# 模型用 PascalCase 属性；
    /// System.Text.Json 默认区分大小写，因此必须开启 PropertyNameCaseInsensitive，
    /// 否则所有结果字段都绑定不上（Success 恒为 false），表现为“算法全部不可用”。
    /// </remarks>
    public async Task<T> CallAsync<T>(string method, params object?[] args)
    {
        var element = await CallRawAsync(method, DefaultTimeout, args).ConfigureAwait(false);
        return element.Deserialize<T>(DeserializeOptions)
               ?? throw new JsonException($"无法反序列化 {method} 的返回值为 {typeof(T).Name}");
    }

    /// <summary>带超时并反序列化。</summary>
    public async Task<T> CallAsync<T>(string method, TimeSpan timeout, params object?[] args)
    {
        var element = await CallRawAsync(method, timeout, args).ConfigureAwait(false);
        return element.Deserialize<T>(DeserializeOptions)
               ?? throw new JsonException($"无法反序列化 {method} 的返回值为 {typeof(T).Name}");
    }

    private static readonly JsonSerializerOptions DeserializeOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private async Task ReadLoopAsync(Process proc)
    {
        var reader = proc.StandardOutput;
        while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            HandleLine(line);
        }
    }

    private void HandleLine(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;

            if (!root.TryGetProperty("id", out var idEl) || !idEl.TryGetInt64(out var id))
                return; // 协议错误响应（无 id），忽略

            if (!_pending.TryRemove(id, out var tcs))
                return;

            if (root.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.String)
            {
                tcs.TrySetException(new EngineException(err.GetString() ?? "未知引擎错误"));
                return;
            }

            if (root.TryGetProperty("result", out var result))
                tcs.TrySetResult(result.Clone());
            else
                tcs.TrySetException(new EngineException("引擎响应缺少 result 字段"));
        }
        catch (JsonException ex)
        {
            // 单行解析失败不拖垮整个读取循环
            Debug.WriteLine($"[EngineClient] 解析失败: {ex.Message}");
        }
    }

    private void DrainStderrAsync(Process proc)
    {
        var reader = proc.StandardError;
        while (reader.ReadLine() is { } line)
        {
            Debug.WriteLine($"[engine] {line}");
        }
    }

    private void OnProcessExited(Process proc)
    {
        if (!ReferenceEquals(proc, _process)) return;
        FailPending("密码引擎进程已退出，请重新执行；若持续失败请到设置页重启引擎。");
        if (!_disposed)
            Crashed?.Invoke(this, "密码引擎进程意外退出，可在「设置 · 关于」重启引擎。");
    }

    private void FailPending(string reason)
    {
        foreach (var key in _pending.Keys)
        {
            if (_pending.TryRemove(key, out var tcs))
                tcs.TrySetException(new EngineException(reason));
        }
    }

    private void Record(string method, long elapsedMs, bool success, string error)
    {
        var entry = new EngineCallLog
        {
            Time = DateTime.Now,
            Method = method,
            ElapsedMs = elapsedMs,
            Success = success,
            Error = error,
        };

        lock (_log)
        {
            _log.Enqueue(entry);
            while (_log.Count > MaxLogEntries) _log.Dequeue();
        }

        try { CallLogged?.Invoke(entry); } catch { /* 监听方异常不影响调用 */ }
    }

    /// <summary>最近的调用日志（按时间正序）。</summary>
    public IReadOnlyList<EngineCallLog> RecentCalls
    {
        get { lock (_log) return _log.ToArray(); }
    }

    public void ClearLog()
    {
        lock (_log) _log.Clear();
    }

    private void EnsureStarted()
    {
        if (IsRunning) return;
        try { Start(); }
        catch (Exception ex) { throw new EngineException($"密码引擎启动失败：{ex.Message}"); }
    }

    private void StopProcess()
    {
        var proc = _process;
        _process = null;
        _stdin = null;

        if (proc is not null)
        {
            try { proc.StandardInput.Close(); } catch { /* ignore */ }
            try
            {
                if (!proc.WaitForExit(1500))
                    proc.Kill(entireProcessTree: true);
            }
            catch { /* ignore */ }
            try { proc.Dispose(); } catch { /* ignore */ }
        }

        FailPending("密码引擎已停止。");
    }

    public void Dispose()
    {
        _disposed = true;
        StopProcess();
    }
}

/// <summary>引擎调用日志条目。</summary>
public sealed class EngineCallLog
{
    public DateTime Time { get; init; }
    public string Method { get; init; } = "";
    public long ElapsedMs { get; init; }
    public bool Success { get; init; }
    public string Error { get; init; } = "";

    public string Summary => $"{Time:HH:mm:ss}   {Method}   {ElapsedMs} ms   {(Success ? "成功" : "失败")}";

    public override string ToString() => Summary;
}

public sealed class EngineException : Exception
{
    public EngineException(string message) : base(message) { }
}
