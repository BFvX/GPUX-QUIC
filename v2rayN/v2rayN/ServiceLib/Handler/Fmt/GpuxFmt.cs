namespace ServiceLib.Handler.Fmt;

/// <summary>
/// GPUX uses separate stream and datagram credentials. Neither key is a
/// transport setting, and adding TLS to Xray's raw stream would double-wrap it.
/// </summary>
public static class GpuxFmt
{
    public static bool Valid(ProfileItem item)
    {
        var extra = item.GetProtocolExtra();
        var address = item.Address?.Trim('[', ']');
        if (string.IsNullOrEmpty(address) || address.Contains('%')
            || !IPAddress.TryParse(address, out var ip)
            || (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != address)
            || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6Multicast
            || (ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] >= 224))
        {
            return false;
        }
        var sni = item.Sni;
        return item.Port is > 0 and <= 65535 && extra.GpuxUdpPort is > 0 and <= 65535 && extra.GpuxUdpPort != item.Port
            && IsKey(item.Password) && IsKey(extra.GpuxUdpKey)
            && !string.Equals(item.Password, extra.GpuxUdpKey, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(sni) && sni.Length <= 253 && sni.Split('.').All(label =>
                label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-'
                && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));
    }

    private static bool IsKey(string? value)
        => value?.Length == 64 && value.Any(c => c != '0') && value.All(char.IsAsciiHexDigit);

    public static ProfileItem? Resolve(string raw, out string message)
    {
        message = ResUI.ConfigurationFormatIncorrect;
        if (raw.Length > 4096 || raw.Any(char.IsControl)
            || !Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            || uri.Scheme != "gpux" || uri.AbsolutePath is not ("" or "/")
            || !raw.StartsWith("gpux://", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        var keys = uri.UserInfo.Split(':');
        if (keys.Length != 2 || !IsKey(keys[0]) || !IsKey(keys[1])) return null;

        var query = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in uri.Query.TrimStart('?').Split('&'))
        {
            var fields = part.Split('=', 2);
            if (fields.Length != 2 || fields[0] is not ("udp" or "sni") ||
                !query.TryAdd(fields[0], Uri.UnescapeDataString(fields[1]))) return null;
        }
        if (!query.TryGetValue("udp", out var udp) || !query.TryGetValue("sni", out var sni)
            || !udp.All(char.IsAsciiDigit) || !int.TryParse(udp, out var udpPort)) return null;
        var remarks = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        if (remarks.Any(char.IsControl)) return null;
        var item = new ProfileItem
        {
            ConfigType = EConfigType.GPUX,
            CoreType = ECoreType.Xray,
            Address = uri.IdnHost,
            Port = uri.Port,
            Password = keys[0],
            Sni = sni,
            Remarks = string.IsNullOrEmpty(remarks) ? "GPUX" : remarks,
        };
        item.SetProtocolExtra(new ProtocolExtraItem { GpuxUdpKey = keys[1], GpuxUdpPort = udpPort });
        return Valid(item) ? item : null;
    }

    public static string? ToUri(ProfileItem item)
    {
        if (!Valid(item)) return null;
        var ip = IPAddress.Parse(item.Address.Trim('[', ']')).ToString();
        var host = ip.Contains(':') ? $"[{ip}]" : ip;
        var extra = item.GetProtocolExtra();
        return $"gpux://{item.Password}:{extra.GpuxUdpKey}@{host}:{item.Port}?udp={extra.GpuxUdpPort}&sni={Uri.EscapeDataString(item.Sni)}#{Uri.EscapeDataString(item.Remarks ?? string.Empty)}";
    }
}
