using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using IpGuard.Models;

namespace IpGuard.Services;

public static class IpcPipeClient
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static async Task<IpcResponse?> SendAsync(
        IpcRequest request,
        string pipeName = IpcPipeServer.DefaultPipeName,
        int connectTimeoutMs = 500,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        try
        {
            await using NamedPipeClientStream client = new(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            using CancellationTokenSource connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(connectTimeoutMs);
            await client.ConnectAsync(connectCts.Token).ConfigureAwait(false);

            using StreamReader reader = new(client, Encoding.UTF8, leaveOpen: true);
            await using StreamWriter writer = new(client, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), leaveOpen: true)
            {
                AutoFlush = true
            };

            string json = JsonSerializer.Serialize(request, JsonOptions);
            await writer.WriteLineAsync(json).ConfigureAwait(false);

            string? responseLine = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(responseLine))
            {
                return null;
            }

            return JsonSerializer.Deserialize<IpcResponse>(responseLine, JsonOptions);
        }
        catch
        {
            return null;
        }
    }
}
