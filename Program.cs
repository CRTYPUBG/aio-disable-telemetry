using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AioDisableTelemetry;

// Domain lists: extracted from emirttac's 24h Windows 11 pcap audit (SNI list), classified by pattern = estimate.
static class Data
{
    public static readonly string[] Core = {
        "v10.events.data.microsoft.com",
        "mobile.events.data.microsoft.com",
        "self.events.data.microsoft.com",
        "v20.events.data.microsoft.com",
        "watson.events.data.microsoft.com",
        "functional.events.data.microsoft.com",
        "browser.events.data.microsoft.com",
        "onedriveclucprodbn20040.blob.core.windows.net",
        "aefd.nelreports.net",
        "onedriveclucprodbn20038.blob.core.windows.net",
        "dcg.microsoft.com",
        "browser.pipe.aria.microsoft.com",
        "onedriveclucprodbn20039.blob.core.windows.net",
        "www.telecommandsvc.microsoft.com",
        "onedriveclucprodbn20045.blob.core.windows.net",
        "onedriveclucprodbn20013.blob.core.windows.net",
        "onedriveclucproddm20039.blob.core.windows.net",
        "onedriveclucproddm20042.blob.core.windows.net",
        "onedriveclucprodbn20016.blob.core.windows.net"
    };
    public static readonly string[] KnownExtra = {
        "vortex.data.microsoft.com",
        "vortex-win.data.microsoft.com",
        "telemetry.microsoft.com",
        "oca.telemetry.microsoft.com",
        "sqm.telemetry.microsoft.com",
        "watson.telemetry.microsoft.com",
        "watson.microsoft.com"
    };
    public static readonly string[] Optional = {
        "ecs.office.com",
        "config.edge.skype.com",
        "activity.windows.com",
        "consent.config.office.com",
        "assets.activity.windows.com",
        "inference.location.live.net",
        "fp.msedge.net",
        "config.svc.cloud.microsoft",
        "cass.api.microsoft.com",
        "clients.config.office.net",
        "substrate.office.com",
        "www.bing.com",
        "assets.msn.com",
        "fd.api.iris.microsoft.com",
        "arc.msn.com",
        "windows.msn.com",
        "www.msn.com",
        "srtb.msn.com",
        "edge-consumer-static.azureedge.net",
        "th.bing.com",
        "api.msn.com",
        "img-s-msn-com.akamaized.net",
        "ris.api.iris.microsoft.com",
        "ms-sso.copilot.microsoft.com",
        "ms-sso.copilot.com",
        "oloobe.officeapps.live.com",
        "content.lifecycle.office.net",
        "prod.rewardsplatform.microsoft.com",
        "c.s-microsoft.com"
    };
    public static readonly string[] Aggressive = { "settings-win.data.microsoft.com" };

    // Defense in depth: nothing matching this is ever written to hosts.
    public static readonly Regex NeverTouch = new(
        @"update\.microsoft\.com|windowsupdate|delivery\.mp|\.dsp\.mp\.|dsx\.mp|displaycatalog|licensing\.mp|smartscreen|wdcp\.|definitionupdates|ctldl|msftconnecttest|wns\.windows|\.wns\.|login\.live|msauth|msftauth|account\.live|account\.microsoft|go\.microsoft\.com|fs\.microsoft\.com|sdx\.microsoft|dds\.microsoft|geo(ver)?\.prod|autopilot|storeedge|cdp\.microsoft|trafficshaping|wosc|discovery\.roaming",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Hive, SubKey, Name, Value, Scope (Core | Optional | Aggressive)
    public static readonly (string Hive, string Key, string Name, int Value, string Scope)[] Reg = {
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0, "Core"),
        ("HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDiagnosticLogCollection", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDumpCollection", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowDeviceNameInTelemetry", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\SQMClient\Windows", "CEIPEnable", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "AITEnable", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableInventory", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableUAR", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisablePCA", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "Disabled", 1, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "MetricsReportingEnabled", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "DiagnosticData", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled", 0, "Core"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy", 1, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", 1, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableSoftLanding", 1, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableTailoredExperiencesWithDiagnosticData", 1, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed", 0, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", 0, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch", 1, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb", 0, "Optional"),
        ("HKCU", @"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1, "Optional"),
        ("HKCU", @"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Edge", "EdgeShoppingAssistantEnabled", 0, "Optional"),
        ("HKLM", @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DisableOneSettingsDownloads", 1, "Aggressive"),
    };

    public static readonly string[] Services = { "DiagTrack", "dmwappushservice" };

    public static readonly string[] Tasks = {
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        @"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        @"\Microsoft\Windows\Application Experience\PcaPatchDbTask",
        @"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        @"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        @"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
        @"\Microsoft\Windows\Autochk\Proxy",
        @"\Microsoft\Windows\Feedback\Siuf\DmClient",
        @"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
        @"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
    };
}

class RegBackup { public string Hive { get; set; } = ""; public string Key { get; set; } = ""; public string Name { get; set; } = "";
    public bool Existed { get; set; } public string? Value { get; set; } public string? Kind { get; set; } }
class SvcBackup { public string Name { get; set; } = ""; public int Start { get; set; } public bool WasRunning { get; set; } }
class State { public List<RegBackup> Registry { get; set; } = new(); public List<SvcBackup> Services { get; set; } = new(); public List<string> Tasks { get; set; } = new(); }

static class Program
{
    const string Begin = "# >>> AIO-DISABLE-TELEMETRY BEGIN";
    const string End = "# <<< AIO-DISABLE-TELEMETRY END";
    static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AIO-Disable-Telemetry");
    static readonly string StateFile = Path.Combine(Root, "backup.json");
    static readonly string HostsFile = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");

    static string Ver =>
        (System.Reflection.Assembly.GetExecutingAssembly()
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .FirstOrDefault() as System.Reflection.AssemblyInformationalVersionAttribute)
            ?.InformationalVersion?.Split('+')[0] ?? "?";

    static void Info(string m) { Console.ForegroundColor = ConsoleColor.Green; Console.WriteLine("[+] " + m); Console.ResetColor(); }
    static void Warn(string m) { Console.ForegroundColor = ConsoleColor.Yellow; Console.WriteLine("[!] " + m); Console.ResetColor(); }

    static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    static int Main(string[] args)
    {
        if (args.Contains("--version")) { Console.WriteLine($"AIO Disable Telemetry {Ver}"); return 0; }
        if (!IsAdmin()) { Warn("Yonetici olarak calistirilmali."); return 1; }
        bool aggressive = args.Contains("--aggressive");
        bool hosts = args.Contains("--hosts");
        bool noRp = args.Contains("--no-restore-point");
        try
        {
            switch (args.FirstOrDefault()?.ToLowerInvariant())
            {
                case "apply": Apply(aggressive, hosts, noRp); break;
                case "restore": Restore(); break;
                case "status": Status(); break;
                default: Menu(); break;
            }
            return 0;
        }
        catch (Exception ex) { Warn("Hata: " + ex.Message); return 2; }
    }

    static void Pause() { Console.Write("\nDevam icin Enter..."); Console.ReadLine(); }

    static void Menu()
    {
        while (true)
        {
            try { Console.Clear(); } catch { }
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"AIO Disable Telemetry v{Ver} (CRTY DEV)");
            Console.ResetColor();
            Console.WriteLine("----------------------------------------");
            Console.WriteLine(" 1) Uygula (registry + servis + gorev)   [onerilen]");
            Console.WriteLine(" 2) Uygula + hosts engeli");
            Console.WriteLine(" 3) Agresif (hosts + settings-win + OneSettings)");
            Console.WriteLine(" 4) Durum");
            Console.WriteLine(" 5) Geri al");
            Console.WriteLine(" 0) Cik");
            Console.Write("\nSecim: ");
            var choice = Console.ReadLine();
            if (choice == null) return;          // girdi kapandi
            choice = choice.Trim();
            if (choice.Length == 0) continue;    // bos Enter: menuyu tekrar ciz
            Console.WriteLine();
            try
            {
                switch (choice)
                {
                    case "1": Apply(false, false, false); break;
                    case "2": Apply(false, true, false); break;
                    case "3": Apply(true, true, false); break;
                    case "4": Status(); break;
                    case "5": Restore(); break;
                    case "0": return;
                    default: Warn("Gecersiz secim."); break;
                }
            }
            catch (Exception ex) { Warn("Hata: " + ex.Message); }
            Pause();                              // sonucu oku, sonra menuye don
        }
    }

    // ---------- state ----------
    static State Load() => File.Exists(StateFile) ? (JsonSerializer.Deserialize<State>(File.ReadAllText(StateFile)) ?? new State()) : new State();
    static void Save(State s) { Directory.CreateDirectory(Root); File.WriteAllText(StateFile, JsonSerializer.Serialize(s, new JsonSerializerOptions { WriteIndented = true })); }

    static RegistryKey Base(string hive) => RegistryKey.OpenBaseKey(hive == "HKLM" ? RegistryHive.LocalMachine : RegistryHive.CurrentUser, RegistryView.Registry64);

    // ---------- apply ----------
    static void Apply(bool aggressive, bool hosts, bool noRestorePoint)
    {
        if (!noRestorePoint) TryRestorePoint();
        var st = Load();
        var scopes = new HashSet<string> { "Core", "Optional" };
        if (aggressive) scopes.Add("Aggressive");

        foreach (var r in Data.Reg)
        {
            if (!scopes.Contains(r.Scope)) continue;
            using var bk = Base(r.Hive);
            if (!st.Registry.Any(x => x.Hive == r.Hive && x.Key == r.Key && x.Name == r.Name))
            {
                using var ro = bk.OpenSubKey(r.Key);
                var old = ro?.GetValue(r.Name);
                st.Registry.Add(new RegBackup {
                    Hive = r.Hive, Key = r.Key, Name = r.Name, Existed = old != null,
                    Value = old?.ToString(), Kind = old != null ? ro!.GetValueKind(r.Name).ToString() : null });
            }
            using var k = bk.CreateSubKey(r.Key, true);
            k.SetValue(r.Name, r.Value, RegistryValueKind.DWord);
        }
        Info("Registry politikalari uygulandi.");

        foreach (var name in Data.Services)
        {
            using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}", true);
            if (svcKey == null) continue;
            bool running = false;
            try { using var sc = new ServiceController(name); running = sc.Status == ServiceControllerStatus.Running;
                  if (running) { sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } }
            catch (Exception ex) { Warn($"{name} durdurulamadi: {ex.Message}"); }
            if (!st.Services.Any(x => x.Name == name))
                st.Services.Add(new SvcBackup { Name = name, Start = Convert.ToInt32(svcKey.GetValue("Start") ?? 3), WasRunning = running });
            svcKey.SetValue("Start", 4, RegistryValueKind.DWord); // 4 = Disabled
        }
        Info("Servisler kapatildi (DiagTrack, dmwappushservice).");

        foreach (var t in Data.Tasks)
        {
            var (code, xml) = Run("schtasks.exe", $"/Query /TN \"{t}\" /XML");
            if (code != 0) continue; // gorev bu surumde yok
            if (xml.Contains("<Enabled>false</Enabled>", StringComparison.OrdinalIgnoreCase)) continue;
            if (!st.Tasks.Contains(t)) st.Tasks.Add(t);
            Run("schtasks.exe", $"/Change /TN \"{t}\" /DISABLE");
        }
        Info("Telemetri gorevleri kapatildi.");

        Save(st);
        if (hosts) ApplyHosts(aggressive);
        Info("Bitti. Tam etki icin yeniden baslat.");
    }

    static void ApplyHosts(bool aggressive)
    {
        var all = Data.Core.Concat(Data.KnownExtra).Concat(Data.Optional).ToList();
        if (aggressive) all.AddRange(Data.Aggressive);
        var safe = all.Select(d => d.ToLowerInvariant()).Distinct().Where(d => !Data.NeverTouch.IsMatch(d)).OrderBy(d => d).ToList();
        Directory.CreateDirectory(Root);
        var bak = Path.Combine(Root, "hosts.original.bak");
        if (!File.Exists(bak)) File.Copy(HostsFile, bak);
        var lines = StripBlock(File.ReadAllLines(HostsFile)).ToList();
        lines.Add(Begin);
        foreach (var d in safe) { lines.Add($"0.0.0.0 {d}"); lines.Add($":: {d}"); }
        lines.Add(End);
        File.WriteAllLines(HostsFile, lines, System.Text.Encoding.ASCII);
        Run("ipconfig.exe", "/flushdns");
        Info($"hosts engeli yazildi: {safe.Count} alan adi.");
        Warn("Defender hosts degisikligini silerse hosts olmadan kullan; diger katmanlar yine calisir.");
    }

    static IEnumerable<string> StripBlock(IEnumerable<string> lines)
    {
        bool skip = false;
        foreach (var l in lines)
        {
            if (l == Begin) { skip = true; continue; }
            if (l == End) { skip = false; continue; }
            if (!skip) yield return l;
        }
    }

    // ---------- restore ----------
    static void Restore()
    {
        if (!File.Exists(StateFile)) Warn("Yedek bulunamadi; yalnizca hosts blogu temizlenecek.");
        var st = Load();
        foreach (var r in st.Registry)
        {
            try
            {
                using var bk = Base(r.Hive);
                if (r.Existed)
                {
                    using var k = bk.CreateSubKey(r.Key, true);
                    if (r.Kind == "DWord") k.SetValue(r.Name, Convert.ToInt32(r.Value), RegistryValueKind.DWord);
                    else if (r.Kind == "String") k.SetValue(r.Name, r.Value ?? "", RegistryValueKind.String);
                    else Warn($"Desteklenmeyen tur ({r.Kind}): {r.Key}\\{r.Name}");
                }
                else { using var k = bk.OpenSubKey(r.Key, true); k?.DeleteValue(r.Name, false); }
            }
            catch (Exception ex) { Warn($"Registry geri alinamadi {r.Key}\\{r.Name}: {ex.Message}"); }
        }
        foreach (var s in st.Services)
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{s.Name}", true);
            key?.SetValue("Start", s.Start, RegistryValueKind.DWord);
            if (s.WasRunning) { try { using var sc = new ServiceController(s.Name); sc.Start(); } catch { } }
        }
        foreach (var t in st.Tasks) Run("schtasks.exe", $"/Change /TN \"{t}\" /ENABLE");
        if (File.Exists(HostsFile)) File.WriteAllLines(HostsFile, StripBlock(File.ReadAllLines(HostsFile)), System.Text.Encoding.ASCII);
        Run("ipconfig.exe", "/flushdns");
        if (File.Exists(StateFile)) File.Move(StateFile, StateFile + ".restored", true);
        Info("Geri alma tamam. Yeniden baslat.");
    }

    // ---------- status ----------
    static void Status()
    {
        Console.WriteLine("--- Durum ---");
        foreach (var n in Data.Services)
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{n}");
            if (k == null) continue;
            string run = "?"; try { using var sc = new ServiceController(n); run = sc.Status.ToString(); } catch { }
            Console.WriteLine($"Servis {n}: {run}, Start={k.GetValue("Start")} (4 = kapali)");
        }
        int ok = 0, tot = 0;
        foreach (var r in Data.Reg.Where(x => x.Scope != "Aggressive"))
        {
            tot++;
            using var k = Base(r.Hive).OpenSubKey(r.Key);
            if (k?.GetValue(r.Name) is int v && v == r.Value) ok++;
        }
        Console.WriteLine($"Registry politikasi: {ok}/{tot} uygulanmis");
        int found = 0, dis = 0;
        foreach (var t in Data.Tasks)
        {
            var (code, xml) = Run("schtasks.exe", $"/Query /TN \"{t}\" /XML");
            if (code != 0) continue;
            found++; if (xml.Contains("<Enabled>false</Enabled>", StringComparison.OrdinalIgnoreCase)) dis++;
        }
        Console.WriteLine($"Gorevler: {dis}/{found} kapali");
        bool h = File.Exists(HostsFile) && File.ReadAllLines(HostsFile).Contains(Begin);
        Console.WriteLine("hosts engeli: " + (h ? "VAR" : "YOK (hic uygulanmadi ya da Defender sildi)"));
        Console.WriteLine("Yedek: " + (File.Exists(StateFile) ? "VAR" : "YOK"));
        Console.WriteLine("Not: Home/Pro surumlerde Windows en az 'Required' tani verisi gonderir; arac bunu tamamen sifirlamaz.");
    }

    // ---------- helpers ----------
    static void TryRestorePoint()
    {
        try
        {
            using var mc = new System.Management.ManagementClass(@"\\.\root\default:SystemRestore");
            var p = mc.GetMethodParameters("CreateRestorePoint");
            p["Description"] = "AIO-Disable-Telemetry"; p["RestorePointType"] = 12; p["EventType"] = 100;
            mc.InvokeMethod("CreateRestorePoint", p, null);
            Info("Geri yukleme noktasi istendi.");
        }
        catch (Exception ex) { Warn("Geri yukleme noktasi olusmadi (sistem korumasi kapali veya 24 saat siniri): " + ex.Message); }
    }

    static (int, string) Run(string exe, string args)
    {
        var psi = new ProcessStartInfo(exe, args) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        using var p = Process.Start(psi)!;
        string o = p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit();
        return (p.ExitCode, o);
    }
}