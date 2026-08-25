using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using AssettoServer.Network.Tcp;
using AssettoServer.Server.Configuration;
using AssettoServer.Server.UserGroup;
using IniParser.Model;
using JetBrains.Annotations;
using Microsoft.AspNetCore.Mvc;

namespace AssettoServer.Server;

[PublicAPI]
public class CSPServerScriptProvider
{
    private readonly Dictionary<int, Func<IActionResult>> _scripts = new();
    private readonly List<RestrictedScript> _restrictedScripts = new();
    private readonly RestrictedScriptDownloads _restrictedDownloads = new();
    private readonly IUserGroup? _debugUserGroup;
    private string _serverScripts = "";
    private string _serverScriptsDebug = "";
    private int _nextScriptId;

    public CSPServerScriptProvider(CSPServerExtraOptions cspServerExtraOptions,
        ACServerConfiguration configuration,
        UserGroupManager userGroupManager,
        CSPServerExtraOptions extraOptions,
        EntryCarManager entryCarManager)
    {
        if (!string.IsNullOrEmpty(configuration.Extra.DebugScriptUserGroup))
        {
            _debugUserGroup = userGroupManager.Resolve(configuration.Extra.DebugScriptUserGroup);
        }

        extraOptions.CSPServerExtraOptionsSending += OnExtraOptionsSending;
        entryCarManager.ClientDisconnected += OnClientDisconnected;
    }

    private async void OnExtraOptionsSending(ACTcpClient sender, CSPServerExtraOptionsSendingEventArgs args)
    {
        using var _ = args.GetDeferral();
        var debug = _debugUserGroup != null && await _debugUserGroup.ContainsAsync(sender.Guid);
        args.Builder.Append(debug ? _serverScriptsDebug : _serverScripts);

        foreach (var script in _restrictedScripts)
        {
            if (!await script.CanAccess(sender)) continue;

            var local = (Program.IsDebugBuild || debug) && !string.IsNullOrEmpty(script.DebugFilename);
            var address = script.DebugFilename!;
            var configuration = script.Configuration;
            if (!local)
            {
                var token = _restrictedDownloads.Add(sender, () => sender.IsConnected, script.Content);
                address = $"'http://{{ServerIP}}:{{ServerHTTPPort}}/api/scripts/restricted/{token}'";
            }
            else
            {
                configuration = DebugConfiguration(configuration);
            }

            args.Builder.Append("\r\n");
            args.Builder.Append(PrepareScriptSection(script.Id, address, script.DebugFilename, configuration));
            args.Builder.Append("\r\n");
        }
    }

    private void OnClientDisconnected(ACTcpClient client, EventArgs args)
        => _restrictedDownloads.Revoke(client);

    public virtual void AddScript(Stream stream, string? debugFilename = null,
        Dictionary<string, object>? configuration = null, bool leaveOpen = false)
    {
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        AddScript(memory.ToArray(), debugFilename, configuration);

        if (!leaveOpen)
        {
            stream.Dispose();
        }
    }

    public virtual void AddScriptFile(string path, string? debugFilename = null,
        Dictionary<string, object>? configuration = null)
        => AddScriptInternal(() => new PhysicalFileResult(path, "text/x-lua")
            { FileDownloadName = debugFilename }, debugFilename, configuration);

    public virtual void AddScript(string script, string? debugFilename = null,
        Dictionary<string, object>? configuration = null)
        => AddScript(Encoding.UTF8.GetBytes(script), debugFilename, configuration);

    public virtual void AddScript(byte[] script, string? debugFilename = null,
        Dictionary<string, object>? configuration = null)
        => AddScriptInternal(() => new FileContentResult(script, "text/x-lua")
            { FileDownloadName = debugFilename }, debugFilename, configuration);

    public virtual void AddRestrictedScript(Stream stream, Func<ACTcpClient, Task<bool>> canAccess,
        string? debugFilename = null, Dictionary<string, object>? configuration = null, bool leaveOpen = false)
    {
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        var bytes = memory.ToArray();
        _restrictedScripts.Add(new RestrictedScript(_nextScriptId++,
            () => new FileContentResult(bytes, "text/x-lua") { FileDownloadName = debugFilename },
            canAccess, debugFilename, configuration));

        if (!leaveOpen)
        {
            stream.Dispose();
        }
    }

    internal IActionResult? GetScript(int scriptId)
        => _scripts.GetValueOrDefault(scriptId)?.Invoke();

    internal IActionResult? GetRestrictedScript(string token)
        => _restrictedDownloads.Get(token);

    private static Dictionary<string, object>? DebugConfiguration(Dictionary<string, object>? configuration)
    {
        if (configuration == null) return null;
        var debug = new Dictionary<string, object>(configuration);
        debug.Remove("CHECKSUM");
        return debug;
    }

    private static string PrepareScriptSection(int id, string address, string? debugFilename = null,
        Dictionary<string, object>? configuration = null)
    {
        var data = new IniData();
        var scriptSection = data[$"SCRIPT_{10 + id}-{debugFilename}"];
        scriptSection["SCRIPT"] = address;

        if (configuration != null)
        {
            foreach ((string key, object value) in configuration)
            {
                scriptSection.AddKey(key, value.ToString());
            }
        }

        return data.ToString();
    }

    private void AddScriptInternal(Func<IActionResult> script, string? debugFilename = null,
        Dictionary<string, object>? configuration = null)
    {
        var id = _nextScriptId++;
        var address = Program.IsDebugBuild && !string.IsNullOrEmpty(debugFilename)
            ? debugFilename
            : $"'http://{{ServerIP}}:{{ServerHTTPPort}}/api/scripts/{id}'";
        var section = PrepareScriptSection(id, address!, debugFilename, configuration);
        _serverScripts += $"\r\n{section}\r\n";

        if (!string.IsNullOrEmpty(debugFilename))
        {
            section = PrepareScriptSection(id, debugFilename, debugFilename, DebugConfiguration(configuration));
            _serverScriptsDebug += $"\r\n{section}\r\n";
        }

        _scripts.Add(id, script);
    }

    private sealed record RestrictedScript(int Id, Func<IActionResult> Content,
        Func<ACTcpClient, Task<bool>> CanAccess, string? DebugFilename,
        Dictionary<string, object>? Configuration);

}

internal sealed class RestrictedScriptDownloads
{
    private readonly ConcurrentDictionary<string, Download> _downloads = new();

    internal string Add(object owner, Func<bool> isAlive, Func<IActionResult> content)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        _downloads[token] = new Download(owner, isAlive, content);
        return token;
    }

    internal IActionResult? Get(string token)
    {
        if (_downloads.TryGetValue(token, out var download) && download.IsAlive())
        {
            return download.Content();
        }

        _downloads.TryRemove(token, out _);
        return null;
    }

    internal void Revoke(object owner)
    {
        foreach (var download in _downloads)
        {
            if (ReferenceEquals(download.Value.Owner, owner))
            {
                _downloads.TryRemove(download.Key, out _);
            }
        }
    }

    private sealed record Download(object Owner, Func<bool> IsAlive, Func<IActionResult> Content);
}
