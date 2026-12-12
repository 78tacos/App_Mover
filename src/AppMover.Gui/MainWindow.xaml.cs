using System.Windows;
using System.Windows.Controls;
using AppMover.Core.Models;
using AppMover.Gui.ViewModels;

namespace AppMover.Gui;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        Loaded += async (_, _) => await _viewModel.RefreshAllAsync();
    }

    private void AppsDataGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is DataGrid grid)
            _viewModel.UpdateSelectedApps(grid.SelectedItems.OfType<InstalledAppInfo>());
    }

    private void BackupPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is PasswordBox pb)
            _viewModel.BackupPassword = pb.Password;
    }

    private void RestorePasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is PasswordBox pb)
            _viewModel.RestorePassword = pb.Password;
    }
}
