using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Q99.Models;

namespace Q99.UI.Services;

public sealed class TrayIconService : IDisposable
{
    private const uint WM_APP = 0x8000;
    private const uint WM_TRAYICON = WM_APP + 1;
    private const int WM_ACTIVATE = 0x0006;
    private const int WM_ACTIVATEAPP = 0x001C;
    private const int WM_LBUTTONUP = 0x0202;
    private const int WM_LBUTTONDBLCLK = 0x0203;
    private const int WM_RBUTTONUP = 0x0205;

    private const uint NIF_MESSAGE = 0x01;
    private const uint NIF_ICON = 0x02;
    private const uint NIF_TIP = 0x04;
    private const uint NIM_ADD = 0x00;
    private const uint NIM_MODIFY = 0x01;
    private const uint NIM_DELETE = 0x02;
    private const uint TrayIconId = 1001;

    private readonly Window _window;
    private readonly Action _toggleWindow;
    private readonly Action _toggleConnect;
    private readonly Action _togglePause;
    private readonly Action _exitApp;
    private readonly ContextMenu _menu;
    private readonly MenuItem _statusItem;
    private readonly MenuItem _showHideItem;
    private readonly MenuItem _pauseItem;
    private readonly MenuItem _connectItem;

    private readonly HwndSource _trayHost;
    private readonly IntPtr _iconDisconnected;
    private readonly IntPtr _iconConnecting;
    private readonly IntPtr _iconPaused;
    private readonly IntPtr _iconReconnecting;
    private IntPtr _iconConnected;

    private IntPtr _currentIcon;
    private ConnectionState _lastState = ConnectionState.Disconnected;
    private string _lastProfile = "Q99";
    private uint _wmTaskbarCreated;
    private bool _added;
    private bool _disposed;

    public TrayIconService(
        Window window,
        Action toggleWindow,
        Action toggleConnect,
        Action togglePause,
        Action exitApp,
        Color initialConnectedColor,
        Color initialBgStart,
        Color initialBgEnd)
    {
        _window = window;
        _toggleWindow = toggleWindow;
        _toggleConnect = toggleConnect;
        _togglePause = togglePause;
        _exitApp = exitApp;

        _statusItem = new MenuItem { Header = "Status: Disconnected", IsEnabled = false };
        _showHideItem = new MenuItem { Header = "Hide Q99" };
        _showHideItem.Click += (_, _) => _toggleWindow();

        _pauseItem = new MenuItem { Header = "Pause (Keep IP)", Visibility = Visibility.Collapsed };
        _pauseItem.Click += (_, _) => _togglePause();

        _connectItem = new MenuItem { Header = "Connect" };
        _connectItem.Click += (_, _) => _toggleConnect();

        var exitItem = new MenuItem { Header = "Exit Q99" };
        exitItem.Click += (_, _) => _exitApp();

        _menu = new ContextMenu { StaysOpen = false };
        _menu.Items.Add(_statusItem);
        _menu.Items.Add(new Separator());
        _menu.Items.Add(_showHideItem);
        _menu.Items.Add(_pauseItem);
        _menu.Items.Add(_connectItem);
        _menu.Items.Add(new Separator());
        _menu.Items.Add(exitItem);

        _iconDisconnected = RenderTrayStateIcon("#1E293B", "#334155", "#64748B", 0.62);
        _iconConnecting   = RenderTrayStateIcon("#451A03", "#78350F", "#D97706", 1.0);
        _iconPaused       = RenderTrayStateIcon("#422006", "#854D0E", "#FBBF24", 1.0);
        _iconReconnecting = RenderTrayStateIcon("#2E1065", "#581C87", "#C084FC", 1.0);
        _iconConnected    = RenderConnectedIcon(initialConnectedColor, initialBgStart, initialBgEnd);
        _currentIcon = _iconDisconnected;

        _wmTaskbarCreated = RegisterWindowMessageW("TaskbarCreated");

        var hostParams = new HwndSourceParameters("Q99TrayHost")
        {
            Width = 0,
            Height = 0,
            WindowStyle = 0
        };
        _trayHost = new HwndSource(hostParams);
        _trayHost.AddHook(WndProc);

        AddOrUpdateTray("Q99 — Disconnected", isAdd: true);
    }

    public void UpdateConnectedPalette(Color connectedColor, Color bgStart, Color bgEnd)
    {
        if (_disposed) return;

        IntPtr newIcon = RenderConnectedIcon(connectedColor, bgStart, bgEnd);
        IntPtr oldIcon = _iconConnected;
        _iconConnected = newIcon;
        DestroyIconSafe(oldIcon);

        if (_lastState == ConnectionState.Connected)
        {
            _currentIcon = _iconConnected;
            UpdateState(_lastState, _lastProfile);
        }
    }

    public void UpdateState(ConnectionState state, string profileTitle)
    {
        if (_disposed) return;
        _lastState = state;
        _lastProfile = profileTitle;

        string statusLabel = GetStatusLabel(state);
        _currentIcon = state switch
        {
            ConnectionState.Connected => _iconConnected,
            ConnectionState.Connecting => _iconConnecting,
            ConnectionState.Paused => _iconPaused,
            ConnectionState.Reconnecting => _iconReconnecting,
            _ => _iconDisconnected
        };

        _statusItem.Header = $"{statusLabel} · {profileTitle}";
        _connectItem.Header = state == ConnectionState.Disconnected ? "Connect" : "Disconnect";

        if (state == ConnectionState.Connected)
        {
            _pauseItem.Header = "Pause (Keep IP)";
            _pauseItem.Visibility = Visibility.Visible;
        }
        else if (state == ConnectionState.Paused)
        {
            _pauseItem.Header = "Resume";
            _pauseItem.Visibility = Visibility.Visible;
        }
        else
        {
            _pauseItem.Visibility = Visibility.Collapsed;
        }

        _showHideItem.Header = _window.IsVisible ? "Hide Q99" : "Show Q99";

        if (_added)
            AddOrUpdateTray(FormatTooltip(state, profileTitle), isAdd: false);
    }

    private static string GetStatusLabel(ConnectionState state) => state switch
    {
        ConnectionState.Connected => "Connected",
        ConnectionState.Connecting => "Connecting...",
        ConnectionState.Paused => "Paused",
        ConnectionState.Reconnecting => "Reconnecting...",
        _ => "Disconnected"
    };

    private static string FormatTooltip(ConnectionState state, string profileTitle)
    {
        string tip = $"Q99 — {GetStatusLabel(state)}\n{profileTitle}";
        return tip.Length > 127 ? tip[..127] : tip;
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (_disposed) return IntPtr.Zero;

        if (_wmTaskbarCreated != 0 && (uint)msg == _wmTaskbarCreated)
        {
            AddOrUpdateTray(FormatTooltip(_lastState, _lastProfile), isAdd: true);
            return IntPtr.Zero;
        }

        if ((msg == WM_ACTIVATE && (wParam.ToInt32() & 0xFFFF) == 0) ||
            (msg == WM_ACTIVATEAPP && wParam == IntPtr.Zero))
        {
            if (_menu.IsOpen)
                _menu.IsOpen = false;
            return IntPtr.Zero;
        }

        if ((uint)msg == WM_TRAYICON)
        {
            int mouseMsg = lParam.ToInt32() & 0xFFFF;
            if (mouseMsg is WM_LBUTTONUP or WM_LBUTTONDBLCLK)
            {
                if (_menu.IsOpen) _menu.IsOpen = false;
                _toggleWindow();
                _showHideItem.Header = _window.IsVisible ? "Hide Q99" : "Show Q99";
                handled = true;
            }
            else if (mouseMsg == WM_RBUTTONUP)
            {
                _showHideItem.Header = _window.IsVisible ? "Hide Q99" : "Show Q99";
                SetForegroundWindow(_trayHost.Handle);
                _menu.Placement = PlacementMode.MousePoint;
                _menu.IsOpen = true;
                handled = true;
            }
        }

        return IntPtr.Zero;
    }

    private void AddOrUpdateTray(string tip, bool isAdd)
    {
        if (_trayHost.Handle == IntPtr.Zero) return;

        var nid = new NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
            hWnd = _trayHost.Handle,
            uID = TrayIconId,
            uFlags = NIF_MESSAGE | NIF_TIP | (_currentIcon != IntPtr.Zero ? NIF_ICON : 0u),
            uCallbackMessage = WM_TRAYICON,
            hIcon = _currentIcon,
            szTip = tip,
            szInfo = "",
            szInfoTitle = ""
        };

        if (Shell_NotifyIconW(isAdd ? NIM_ADD : NIM_MODIFY, ref nid))
            _added = true;
    }

    private static IntPtr RenderConnectedIcon(Color qColor, Color bgStart, Color bgEnd)
    {
        string qHex = $"#{qColor.R:X2}{qColor.G:X2}{qColor.B:X2}";
        string sHex = $"#{bgStart.R:X2}{bgStart.G:X2}{bgStart.B:X2}";
        string eHex = $"#{bgEnd.R:X2}{bgEnd.G:X2}{bgEnd.B:X2}";
        return RenderTrayStateIcon(sHex, eHex, qHex, 1.0);
    }

    private static IntPtr RenderTrayStateIcon(string bgStartHex, string bgEndHex, string qHex, double opacity)
    {
        const int size = 32;
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.PushOpacity(opacity);

            var bgBrush = new LinearGradientBrush(
                (Color)ColorConverter.ConvertFromString(bgStartHex),
                (Color)ColorConverter.ConvertFromString(bgEndHex),
                45);
            bgBrush.Freeze();

            dc.DrawRoundedRectangle(bgBrush, null, new Rect(2, 2, size - 4, size - 4), 7, 7);

            var qBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(qHex));
            qBrush.Freeze();
            var pen = new Pen(qBrush, 3.6)
            {
                StartLineCap = PenLineCap.Round,
                EndLineCap = PenLineCap.Round
            };
            pen.Freeze();

            dc.DrawEllipse(null, pen, new Point(15.2, 15.2), 7.2, 7.2);
            dc.DrawLine(pen, new Point(18.0, 18.0), new Point(24.2, 24.2));

            dc.Pop();
        }

        var rtb = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(visual);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));

        using var ms = new MemoryStream();
        encoder.Save(ms);
        byte[] pngBytes = ms.ToArray();

        IntPtr buf = Marshal.AllocHGlobal(pngBytes.Length);
        try
        {
            Marshal.Copy(pngBytes, 0, buf, pngBytes.Length);
            return CreateIconFromResourceEx(buf, (uint)pngBytes.Length, true, 0x00030000, size, size, 0);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        _menu.IsOpen = false;
        _trayHost.RemoveHook(WndProc);

        if (_added && _trayHost.Handle != IntPtr.Zero)
        {
            var nid = new NOTIFYICONDATAW
            {
                cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
                hWnd = _trayHost.Handle,
                uID = TrayIconId,
                szTip = "",
                szInfo = "",
                szInfoTitle = ""
            };
            Shell_NotifyIconW(NIM_DELETE, ref nid);
            _added = false;
        }

        _trayHost.Dispose();

        DestroyIconSafe(_iconDisconnected);
        DestroyIconSafe(_iconConnecting);
        DestroyIconSafe(_iconPaused);
        DestroyIconSafe(_iconConnected);
        DestroyIconSafe(_iconReconnecting);
        _iconConnected = IntPtr.Zero;
        _currentIcon = IntPtr.Zero;
    }

    private static void DestroyIconSafe(IntPtr hIcon)
    {
        if (hIcon != IntPtr.Zero)
            DestroyIcon(hIcon);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr CreateIconFromResourceEx(
        IntPtr pbIconBits, uint cbIconBits, bool fIcon, uint dwVersion,
        int cxDesired, int cyDesired, uint uFlags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
