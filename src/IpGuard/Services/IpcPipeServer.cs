using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using IpGuard.Models;

namespace IpGuard.Services;

public sealed class IpcPipeServer : IDisposable
{
    public const string DefaultPipeName = "IpGuardPipe";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly string _pipeName;
    private readonly Func<IpcRequest, Task<IpcResponse>> _handler;
    private readonly CancellationTokenSource _cts = new();
    private Task? _listenLoop;
    private bool _disposed;

    public IpcPipeServer(Func<IpcRequest, Task<IpcResponse>> handler, string pipeName = DefaultPipeName)
    {
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _pipeName = pipeName;
    }

    public void Start()
    {
        if (_listenLoop is not null)
        {
            return;
        }

        _listenLoop = Task.Run(() => ListenLoopAsync(_cts.Token));
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = CreateSecuredServerStream(_pipeName);
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                NamedPipeServerStream connectedStream = server;
                server = null; // Ownership transferred to client task.
                _ = Task.Run(() => HandleClientAsync(connectedStream, ct), ct);
            }
            catch (OperationCanceledException)
            {
                server?.Dispose();
                break;
            }
            catch
            {
                server?.Dispose();
                await Task.Delay(150, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream stream, CancellationToken ct)
    {
        await using (stream)
        {
            try
            {
                using StreamReader reader = new(stream, Encoding.UTF8, leaveOpen: true);
                await using StreamWriter writer = new(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), leaveOpen: true)
                {
                    AutoFlush = true
                };

                string? line = await ReadBoundedLineAsync(reader, 65536, ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line))
                {
                    return;
                }

                IpcRequest? request = JsonSerializer.Deserialize<IpcRequest>(line, JsonOptions);
                IpcResponse response = request is null
                    ? new IpcResponse { Ok = false, ErrorMessage = "Некорректный запрос IPC" }
                    : await _handler(request).ConfigureAwait(false);

                string responseJson = JsonSerializer.Serialize(response, JsonOptions);
                await writer.WriteLineAsync(responseJson).ConfigureAwait(false);
            }
            catch
            {
                // Ignore broken pipe from disconnecting client.
            }
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        StringBuilder sb = new();
        char[] buf = new char[1024];

        while (sb.Length < maxChars)
        {
            int remaining = Math.Min(buf.Length, maxChars - sb.Length);
            int read = await reader.ReadAsync(buf.AsMemory(0, remaining), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            for (int i = 0; i < read; i++)
            {
                if (buf[i] == '\n')
                {
                    return sb.ToString().TrimEnd('\r');
                }

                sb.Append(buf[i]);
            }
        }

        return sb.Length >= maxChars ? null : sb.ToString();
    }

    private static NamedPipeServerStream CreateSecuredServerStream(string pipeName)
    {
        PipeSecurity security = new();
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();

        if (identity.User is not null)
        {
            security.AddAccessRule(new PipeAccessRule(
                identity.User,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        SecurityIdentifier adminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.AddAccessRule(new PipeAccessRule(
            adminsSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        SecurityIdentifier interactiveSid = new(WellKnownSidType.InteractiveSid, null);
        security.AddAccessRule(new PipeAccessRule(
            interactiveSid,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 4096,
            outBufferSize: 4096,
            pipeSecurity: security);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        try
        {
            // Unblock any pending WaitForConnectionAsync cleanly.
            using NamedPipeClientStream wake = new(".", _pipeName, PipeDirection.InOut);
            wake.Connect(50);
        }
        catch
        {
            // Expected if already shutting down.
        }

        _cts.Dispose();
    }
}
