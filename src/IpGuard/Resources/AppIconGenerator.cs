using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace IpGuard.Resources;

public enum ShieldVisualState
{
    Inactive,
    ArmedOk,
    ArmedMismatch,
    Blocked
}

public static class AppIconGenerator
{
    public static System.Drawing.Icon CreateTrayIcon(ShieldVisualState state)
    {
        using Bitmap bmp = RenderShieldBitmap(state, 32);
        nint hIcon = bmp.GetHicon();
        try
        {
            using System.Drawing.Icon temp = System.Drawing.Icon.FromHandle(hIcon);
            return (System.Drawing.Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public static ImageSource CreateWindowIcon(ShieldVisualState state)
    {
        using Bitmap bmp = RenderShieldBitmap(state, 64);
        nint hBitmap = bmp.GetHbitmap();
        try
        {
            BitmapSource src = Imaging.CreateBitmapSourceFromHBitmap(
                hBitmap,
                IntPtr.Zero,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            src.Freeze();
            return src;
        }
        finally
        {
            DeleteObject(hBitmap);
        }
    }

    private static Bitmap RenderShieldBitmap(ShieldVisualState state, int size)
    {
        Bitmap bmp = new(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using Graphics g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(System.Drawing.Color.Transparent);

        (System.Drawing.Color fill, System.Drawing.Color stroke) = state switch
        {
            ShieldVisualState.ArmedOk => (System.Drawing.Color.FromArgb(255, 16, 185, 129), System.Drawing.Color.FromArgb(255, 167, 243, 208)),
            ShieldVisualState.ArmedMismatch => (System.Drawing.Color.FromArgb(255, 245, 158, 11), System.Drawing.Color.FromArgb(255, 253, 230, 138)),
            ShieldVisualState.Blocked => (System.Drawing.Color.FromArgb(255, 239, 68, 68), System.Drawing.Color.FromArgb(255, 254, 202, 202)),
            _ => (System.Drawing.Color.FromArgb(255, 100, 116, 139), System.Drawing.Color.FromArgb(255, 203, 213, 225))
        };

        float s = size;
        using GraphicsPath shield = new();
        PointF[] pts =
        [
            new PointF(s * 0.50f, s * 0.08f),
            new PointF(s * 0.86f, s * 0.22f),
            new PointF(s * 0.83f, s * 0.56f),
            new PointF(s * 0.50f, s * 0.92f),
            new PointF(s * 0.17f, s * 0.56f),
            new PointF(s * 0.14f, s * 0.22f)
        ];
        shield.AddPolygon(pts);

        using SolidBrush fillBrush = new(fill);
        using System.Drawing.Pen borderPen = new(stroke, Math.Max(1.5f, s * 0.06f))
        {
            LineJoin = LineJoin.Round
        };

        g.FillPath(fillBrush, shield);
        g.DrawPath(borderPen, shield);

        // Draw inner lock keyhole dot/arch
        using SolidBrush innerBrush = new(System.Drawing.Color.FromArgb(245, 15, 17, 23));
        float dotSize = s * 0.20f;
        g.FillEllipse(innerBrush, s * 0.50f - dotSize / 2f, s * 0.38f, dotSize, dotSize);
        g.FillRectangle(innerBrush, s * 0.45f, s * 0.50f, s * 0.10f, s * 0.18f);

        return bmp;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern bool DeleteObject(nint hObject);
}
