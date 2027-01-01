namespace ServiceLib.Tests.CoreConfig.V2ray;

public class GpuxTests : CoreConfigV2rayServiceTestsBase
{
    private static readonly string Tcp = new('a', 64);
    private static readonly string Udp = new('b', 64);
    private static string Link(string host) =>
        $"gpux://{Tcp}:{Udp}@{host}:24807?udp=24806&sni=test.example.org#Tokyo%20%2B%20QUIC";

    [Test]
    public async Task GpuxLinksGenerateNativeXrayConfig()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        foreach (var host in new[] { "192.0.2.7", "[2001:db8::7]" })
        {
            var link = Link(host);
            var node = FmtHandler.ResolveConfig(link, out _) ?? throw new InvalidOperationException("GPUX import failed");
            await node.CoreType.Should().BeEqualTo(ECoreType.Xray);
            await node.ConfigType.Should().BeEqualTo(EConfigType.GPUX);
            await FmtHandler.GetShareUri(node).Should().BeEqualTo(link);
            var ctx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
            var proxy = GenerateConfig(ctx).outbounds.Single(o => o.tag == Global.ProxyTag);
            await proxy.protocol.Should().BeEqualTo("gpux");
            await proxy.settings.address!.GetValue<string>().Should().BeEqualTo(host.Trim('[', ']'));
            await proxy.settings.port.Should().BeEqualTo(24807);
            await proxy.settings.udpPort.Should().BeEqualTo(24806);
            await proxy.settings.serverName.Should().BeEqualTo("test.example.org");
            await proxy.settings.password.Should().BeEqualTo(Tcp);
            await proxy.settings.udpKey.Should().BeEqualTo(Udp);
            await proxy.settings.mtu.Should().BeEqualTo(1400);
        }
    }

    [Test]
    public async Task GpuxTunUsesNativeXrayWithoutLoopbackProxy()
    {
        var config = CoreConfigTestFactory.CreateConfigWithTun(ECoreType.Xray, enableIPv6Address: false);
        config.Inbound.First().LocalPort = 11808;
        config.TunModeItem.EnableLegacyProtect = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = FmtHandler.ResolveConfig(Link("192.0.2.7"), out _)!;
        var ctx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var data = GenerateConfig(ctx);
        await data.inbounds.Should().Contain(i => i.protocol == "tun");
        await data.inbounds.Should().Contain(i => i.protocol == "mixed" && i.port == 11808);
        await data.outbounds.Should().Contain(o => o.protocol == "gpux");
        if (data.outbounds.Any(o => o.protocol == "socks") || JsonUtils.Serialize(data).Contains("10808"))
            throw new InvalidOperationException("Unexpected legacy loop");
        var upstreamUpdates = CoreInfoManager.Instance.GetCheckUpdateCoreTypes();
        if (upstreamUpdates.Contains(ECoreType.Xray) || upstreamUpdates.Contains(ECoreType.v2rayN))
            throw new InvalidOperationException("Upstream build would replace GPUX");
    }

    [Test]
    public async Task GpuxRejectsMalformedAndAmbiguousProfiles()
    {
        var good = Link("192.0.2.7");
        foreach (var bad in new[] {
            good.Replace(Udp, Tcp), good.Replace(Tcp, "short"),
            good.Replace(Tcp, new string('0', 64)), good.Replace("24806", "24807"),
            good.Replace("24806", "65536"), good.Replace("24807", "0"),
            good.Replace("sni=", "udp=9999&sni="), good.Replace("test.example", "test..example"),
            good.Replace("sni=", "insecure=1&sni="), good.Replace("udp=", "u="),
            Link("example.org"), Link("0.0.0.0"), Link("[::]"), good + "%0a"
        })
        {
            await FmtHandler.ResolveConfig(bad, out _).Should().BeNull();
        }
    }
}
