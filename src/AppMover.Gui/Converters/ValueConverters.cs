using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using AppMover.Core.Models;
using AppMover.Core.Services;

namespace AppMover.Gui.Converters;

public sealed class ByteSizeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            long l => FormatHelper.FormatBytes(l),
            int i => FormatHelper.FormatBytes(i),
            _ => "—"
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool flag = value is bool b && b;
        if (Invert || (parameter is string s && s.Equals("invert", StringComparison.OrdinalIgnoreCase)))
            flag = !flag;
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class UsagePercentToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush LowBrush = new(Color.FromRgb(0x22, 0xC5, 0x5E));
    private static readonly SolidColorBrush MedBrush = new(Color.FromRgb(0xF5, 0x9E, 0x0B));
    private static readonly SolidColorBrush HighBrush = new(Color.FromRgb(0xEF, 0x44, 0x44));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        double pct = value is double d ? d : 0;
        if (pct >= 85) return HighBrush;
        if (pct >= 70) return MedBrush;
        return LowBrush;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class HealthToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush Green = new(Color.FromRgb(0x22, 0xC5, 0x5E));
    private static readonly SolidColorBrush Blue = new(Color.FromRgb(0x60, 0xA5, 0xFA));
    private static readonly SolidColorBrush Amber = new(Color.FromRgb(0xF5, 0x9E, 0x0B));
    private static readonly SolidColorBrush Red = new(Color.FromRgb(0xEF, 0x44, 0x44));
    private static readonly SolidColorBrush Gray = new(Color.FromRgb(0x94, 0xA3, 0xB8));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            LinkHealthStatus.Healthy => Green,
            LinkHealthStatus.Restored => Blue,
            LinkHealthStatus.JunctionMissing or LinkHealthStatus.JunctionTargetMismatch or LinkHealthStatus.OriginalIsNotJunction => Amber,
            LinkHealthStatus.DestinationMissing => Red,
            BatchItemStatus.Completed or BatchItemStatus.DryRunPassed => Green,
            BatchItemStatus.Moving or BatchItemStatus.Checking => Blue,
            BatchItemStatus.Failed => Red,
            BatchItemStatus.Cancelled => Amber,
            _ => Gray
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
