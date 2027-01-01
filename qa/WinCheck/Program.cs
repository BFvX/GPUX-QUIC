using System.Text.Json;
using ServiceLib.Enums;
using ServiceLib.Handler.Fmt;
using ServiceLib.Handler.Data;
using ServiceLib.Manager;
using ServiceLib.Handler.Builder;
using ServiceLib.Helper;
using ServiceLib.Models.Entities;
using ServiceLib.Services.CoreConfig;

if (!AppManager.Instance.InitApp() || !AppManager.Instance.InitComponents()) throw new Exception("init failed");
var cfg = ConfigTextHandler.Config;
if (cfg.TunModeItem.EnableTun || cfg.TunModeItem.EnableLegacyProtect || cfg.SystemProxyItem.SysProxyType != ESysProxyType.Unchanged)
    throw new Exception("unsafe defaults");
var link = $"gpux://{new string('a',64)}:{new string('b',64)}@192.0.2.7:24807?udp=24806&sni=example.org#Tokyo%20test";
var node = FmtHandler.ResolveConfig(link, out _) ?? throw new Exception("parse failed");
if (await ConfigDbHandler.AddBatchServers(link, "", false) != 1) throw new Exception("bulk import failed");
var imported = await SQLiteHelper.Instance.TableAsync<ProfileItem>().FirstOrDefaultAsync(t=>t.Remarks=="Tokyo test");
if (imported == null || GpuxFmt.ToUri(imported)!=link) throw new Exception("batch profile round trip");
Console.WriteLine("Native clipboard-import handler round trip passed with a synthetic profile.");
node = imported;
cfg.TunModeItem.EnableTun = true; // in memory only
var all = await CoreConfigContextBuilder.BuildAll(cfg, node);
var ctx = all.MainResult.Context;
if (!all.Success || all.PreSocksResult != null || !ctx.IsTunEnabled || ctx.RunCoreType != ECoreType.Xray)
    throw new Exception("unexpected helper or route");
var generated = new CoreConfigV2rayService(ctx).GenerateClientConfigContent();
if (!generated.Success) throw new Exception("TUN generation failed");
var data = generated.Data!.ToString()!;
using var doc = JsonDocument.Parse(data);
if (!doc.RootElement.GetProperty("inbounds").EnumerateArray().Any(x => x.GetProperty("protocol").GetString()=="tun")) throw new Exception("no TUN");
if (data.Contains("10808")) throw new Exception("legacy dependency");
if (doc.RootElement.GetProperty("outbounds").EnumerateArray().Any(x => x.GetProperty("protocol").GetString()=="socks")) throw new Exception("unexpected SOCKS");
var proxy = doc.RootElement.GetProperty("outbounds").EnumerateArray().Single(o=>o.GetProperty("protocol").GetString()=="gpux");
if(string.IsNullOrWhiteSpace(proxy.GetProperty("streamSettings").GetProperty("sockopt").GetProperty("interface").GetString()))throw new Exception("uplink missing");
File.WriteAllText(Path.Combine(args[0],"tun-synthetic.json"),data);
var test = new CoreConfigV2rayService(ctx).GenerateClientSpeedtestConfig(11981);
if (!test.Success) throw new Exception("speedtest generation failed");
File.WriteAllText(Path.Combine(args[0],"speedtest-synthetic.json"),test.Data!.ToString()!);
Console.WriteLine("WPF builder passed. Native TUN, no legacy SOCKS, literal endpoint with explicit NIC, GUI speed-test config OK. No adapters started.");
