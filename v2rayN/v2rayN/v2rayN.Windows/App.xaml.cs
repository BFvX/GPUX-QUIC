using ServiceLib.Helper;
using v2rayN.Manager;
using v2rayN.Views;

namespace v2rayN;

/// <summary>
/// Interaction logic for App.xaml
/// </summary>
public partial class App
{
    public static EventWaitHandle ProgramStarted;

    public App()
    {
        DispatcherUnhandledException += App_DispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += CurrentDomain_UnhandledException;
        TaskScheduler.UnobservedTaskException += TaskScheduler_UnobservedTaskException;
    }

    /// <summary>
    /// Open only one process
    /// </summary>
    /// <param name="e"></param>
    protected override void OnStartup(StartupEventArgs e)
    {
        var exePathKey = Utils.GetMd5(Utils.GetExePath());

        var rebootas = e.Args.Any(t => t == Global.RebootAs);
        ProgramStarted = new EventWaitHandle(false, EventResetMode.AutoReset, exePathKey, out var bCreatedNew);
        if (!rebootas && !bCreatedNew)
        {
            if (e.Args.Contains("--gpux-init")) Environment.Exit(3);
            ProgramStarted.Set();
            Environment.Exit(0);
            return;
        }

        if (!AppManager.Instance.InitApp())
        {
            UI.Show($"Loading GUI configuration file is abnormal,please restart the application{Environment.NewLine}加载GUI配置文件异常,请重启应用");
            Environment.Exit(0);
            return;
        }

        AppManager.Instance.WindowDialog = new WindowDialog();

        AppManager.Instance.InitComponents();

        // Optional first-run provisioning. Read one link from redirected stdin,
        // never from command-line arguments, a log, or the system clipboard.
        // Do not start a core, change a system setting, or replace existing nodes.
        if (e.Args is ["--gpux-init"])
        {
            Environment.Exit(Task.Run(InitializeGpuxAsync).GetAwaiter().GetResult());
            return;
        }

        RxAppBuilder.CreateReactiveUIBuilder()
            .WithWpf()
            .BuildApp();

        base.OnStartup(e);

        var mainWindowViewModel = new MainWindowViewModel();
        var viewFor = SimpleViewLocator.Instance.ResolveView(mainWindowViewModel);
        viewFor!.ViewModel = mainWindowViewModel;

        var mainWindow = (MainWindow)viewFor;
        mainWindow.Show();
        MainWindow = mainWindow;
    }

    private static async Task<int> InitializeGpuxAsync()
    {
        try
        {
            if (!Console.IsInputRedirected) return 4;
            if (await SQLiteHelper.Instance.TableAsync<ProfileItem>().FirstOrDefaultAsync() != null) return 5;
            using var reader = new StreamReader(Console.OpenStandardInput(), new System.Text.UTF8Encoding(false, true));
            var buffer = new char[4100];
            var length = await reader.ReadBlockAsync(buffer);
            if (length == buffer.Length) return 6;
            var line = new string(buffer, 0, length).Trim();
            var node = ServiceLib.Handler.Fmt.GpuxFmt.Resolve(line, out _);
            if (node == null || await ConfigDbHandler.AddServer(node) != 0) return 7;
            var saved = await ConfigDbQuery.GetProfileItem(node.IndexId);
            if (saved == null || ServiceLib.Handler.Fmt.GpuxFmt.ToUri(saved) != ServiceLib.Handler.Fmt.GpuxFmt.ToUri(node))
                return 8;
            if (await ConfigTextHandler.SetDefaultServerIndex(saved.IndexId) != 0) return 9;
            return await ConfigTextHandler.SaveConfig() == 0 ? 0 : 10;
        }
        catch
        {
            return 11;
        }
    }

    private void App_DispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Logging.SaveLog("App_DispatcherUnhandledException", e.Exception);
        e.Handled = true;
    }

    private void CurrentDomain_UnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject != null)
        {
            Logging.SaveLog("CurrentDomain_UnhandledException", (Exception)e.ExceptionObject);
        }
    }

    private void TaskScheduler_UnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        Logging.SaveLog("TaskScheduler_UnobservedTaskException", e.Exception);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Logging.SaveLog("OnExit");
        base.OnExit(e);
        Process.GetCurrentProcess().Kill();
    }
}
