using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Windows;
using System.Windows.Data;
using Microsoft.Win32;
using AppMover.Core.Models;
using AppMover.Core.Native;
using AppMover.Core.Services;

namespace AppMover.Gui.ViewModels;

public sealed class BatchItemViewModel : ViewModelBase
{
    public BatchMoveItem Model { get; }

    public BatchItemViewModel(BatchMoveItem model) => Model = model;

    public string DisplayName
    {
        get => Model.DisplayName;
        set { Model.DisplayName = value; OnPropertyChanged(); }
    }

    public string SourcePath => Model.SourcePath;
    public string DestinationPath => Model.DestinationPath;
    public long? EstimatedBytes => Model.EstimatedBytes;

    public BatchItemStatus Status
    {
        get => Model.Status;
        set { Model.Status = value; OnPropertyChanged(); }
    }

    public string StatusMessage
    {
        get => Model.StatusMessage;
        set { Model.StatusMessage = value; OnPropertyChanged(); }
    }

    public double ProgressPercent
    {
        get => Model.ProgressPercent;
        set { Model.ProgressPercent = value; OnPropertyChanged(); }
    }

    public void RefreshFromModel()
    {
        OnPropertyChanged(nameof(Status));
        OnPropertyChanged(nameof(StatusMessage));
        OnPropertyChanged(nameof(ProgressPercent));
    }
}

public sealed class MainViewModel : ViewModelBase
{
    private readonly SettingsStore _settingsStore = new();
    private readonly FileSystemScanner _fsScanner = new();
    private readonly InstalledAppScanner _appScanner = new();
    private readonly SafetyValidator _validator;
    private readonly MoveHistoryStore _historyStore = new();
    private readonly AppMoveEngine _engine;
    private readonly BatchQueueRunner _batchRunner;
    private readonly CompanionDataFinder _companionFinder;
    private readonly JunctionManagerService _junctionService;
    private readonly UwpAndKnownFolderService _uwpAndFolders;
    private readonly OfflineWindowsService _offlineService;
    private readonly BackupArchiveService _backupService = new();

    private AppMoverSettings _settings = new();
    private CancellationTokenSource? _activeCts;
    private List<LockedProcessInfo> _lastQuickLockingProcesses = new();

    public MainViewModel()
    {
        _validator = new SafetyValidator(_fsScanner);
        _engine = new AppMoveEngine(_historyStore, _validator);
        _batchRunner = new BatchQueueRunner(_engine);
        _companionFinder = new CompanionDataFinder(_fsScanner);
        _junctionService = new JunctionManagerService(_historyStore);
        _uwpAndFolders = new UwpAndKnownFolderService(_fsScanner);
        _offlineService = new OfflineWindowsService(_engine, _fsScanner);

        AppsView = CollectionViewSource.GetDefaultView(InstalledApps);
        AppsView.Filter = FilterInstalledApp;

        // Navigation & Global
        SelectSectionCommand = new RelayCommand(p => { if (p is string s) ActiveSection = s; });
        RefreshAllCommand = new AsyncRelayCommand(RefreshAllAsync);
        RestartAsAdminCommand = new RelayCommand(RestartAsAdmin, () => !IsAdministrator);
        CancelActiveOperationCommand = new RelayCommand(CancelActiveOperation, () => IsBusy);
        ToggleLogCommand = new RelayCommand(() => IsLogExpanded = !IsLogExpanded);

        // Quick Move
        BrowseQuickSourceCommand = new RelayCommand(BrowseQuickSource);
        BrowseQuickDestCommand = new RelayCommand(BrowseQuickDest);
        BrowseDefaultDestRootCommand = new RelayCommand(BrowseDefaultDestRoot);
        CheckQuickMoveCommand = new AsyncRelayCommand(RunQuickSafetyCheckAsync, () => !IsBusy);
        CloseQuickLocksCommand = new AsyncRelayCommand(CloseQuickLockingProcessesAsync, () => !IsBusy && HasQuickLockingProcesses);
        AddQuickToQueueCommand = new RelayCommand(AddQuickToQueue, () => !string.IsNullOrWhiteSpace(QuickSourcePath));
        RunQuickMoveCommand = new AsyncRelayCommand(RunQuickMoveAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(QuickSourcePath));
        SendQuickToBackupCommand = new RelayCommand(() =>
        {
            if (!string.IsNullOrWhiteSpace(QuickSourcePath))
                PrepareBackupForFolder(QuickSourcePath, QuickDisplayName);
        }, () => !string.IsNullOrWhiteSpace(QuickSourcePath));

        // Installed Apps + Multi-Select + Companions + Custom Folders
        ScanAppsCommand = new AsyncRelayCommand(() => LoadInstalledAppsAsync(false), () => !IsBusy);
        CalculateAppSizesCommand = new AsyncRelayCommand(() => LoadInstalledAppsAsync(true), () => !IsBusy);
        QueueSelectedAppsCommand = new RelayCommand(QueueSelectedApps, () => SelectedApps.Count > 0 || (SelectedApp != null && !SelectedApp.IsAlreadyMoved));
        OpenSelectedAppFolderCommand = new RelayCommand(() => OpenInExplorer(SelectedApp?.InstallLocation), () => SelectedApp != null);
        FindCompanionsCommand = new AsyncRelayCommand(FindCompanionsForSelectedAppAsync, () => !IsBusy && SelectedApp != null);
        QueueSelectedCompanionCommand = new RelayCommand(QueueSelectedCompanion, () => SelectedCompanion != null && !SelectedCompanion.IsJunction);
        AddCustomScanFolderCommand = new RelayCommand(AddCustomScanFolder);
        RemoveCustomScanFolderCommand = new RelayCommand(RemoveSelectedCustomScanFolder, () => !string.IsNullOrWhiteSpace(SelectedCustomScanFolder));
        SetSourceFilterCommand = new RelayCommand(p => { if (p is string s) AppSourceFilter = s; });
        BackupSelectedAppCommand = new RelayCommand(() =>
        {
            if (SelectedApp != null) PrepareBackupForFolder(SelectedApp.InstallLocation, SelectedApp.Name);
        }, () => SelectedApp != null);

        // Space Scanner
        BrowseScanPathCommand = new RelayCommand(BrowseScanPath);
        RunSpaceScanCommand = new AsyncRelayCommand(RunSpaceScanAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(SpaceScanPath));
        ScanDriveCommand = new AsyncRelayCommand(async p =>
        {
            if (p is DriveInfoModel drive)
            {
                SpaceScanPath = drive.Name;
                ActiveSection = "Scanner";
                await RunSpaceScanAsync();
            }
        }, _ => !IsBusy);
        ScanPresetPathCommand = new AsyncRelayCommand(async p =>
        {
            if (p is string path && Directory.Exists(path))
            {
                SpaceScanPath = path;
                await RunSpaceScanAsync();
            }
        }, _ => !IsBusy);
        SpaceScanUpCommand = new AsyncRelayCommand(SpaceScanUpAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(SpaceScanPath));
        DrillDownScanEntryCommand = new AsyncRelayCommand(DrillDownSelectedScanEntryAsync, () => !IsBusy && SelectedScanEntry != null && !SelectedScanEntry.IsJunction);
        QueueSelectedScanEntryCommand = new RelayCommand(QueueSelectedScanEntry, () => SelectedScanEntry != null && !SelectedScanEntry.IsJunction);
        BackupSelectedScanEntryCommand = new RelayCommand(() =>
        {
            if (SelectedScanEntry != null && !SelectedScanEntry.IsJunction)
                PrepareBackupForFolder(SelectedScanEntry.FullPath, SelectedScanEntry.Name);
        }, () => SelectedScanEntry != null && !SelectedScanEntry.IsJunction);

        // Batch Queue
        RunBatchQueueCommand = new AsyncRelayCommand(() => ExecuteBatchQueueAsync(dryRun: false), () => !IsBusy && BatchQueue.Count > 0);
        DryRunBatchQueueCommand = new AsyncRelayCommand(() => ExecuteBatchQueueAsync(dryRun: true), () => !IsBusy && BatchQueue.Count > 0);
        RemoveSelectedBatchItemCommand = new RelayCommand(RemoveSelectedBatchItem, () => !IsBusy && SelectedBatchItem != null);
        ClearCompletedBatchItemsCommand = new RelayCommand(ClearCompletedBatchItems, () => !IsBusy && BatchQueue.Count > 0);

        // History & Junction Repair
        RefreshHistoryCommand = new RelayCommand(LoadHistory);
        RestoreSelectedHistoryCommand = new AsyncRelayCommand(() => RestoreSelectedHistoryAsync(dryRun: false), () => !IsBusy && SelectedHistoryItem?.CanRestore == true);
        DryRunRestoreHistoryCommand = new AsyncRelayCommand(() => RestoreSelectedHistoryAsync(dryRun: true), () => !IsBusy && SelectedHistoryItem?.CanRestore == true);
        OpenHistoryOriginalCommand = new RelayCommand(() => OpenInExplorer(SelectedHistoryItem?.Record.OriginalPath), () => SelectedHistoryItem != null);
        OpenHistoryTargetCommand = new RelayCommand(() => OpenInExplorer(SelectedHistoryItem?.Record.DestinationPath), () => SelectedHistoryItem != null);
        BrowseJunctionScanPathCommand = new RelayCommand(BrowseJunctionScanPath);
        ScanJunctionsCommand = new AsyncRelayCommand(ScanJunctionsAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(JunctionScanRoot));
        RelinkSelectedJunctionCommand = new RelayCommand(RelinkSelectedJunction, () => !IsBusy && SelectedDiscoveredJunction != null);
        BulkRemapJunctionDriveCommand = new RelayCommand(BulkRemapJunctionDrive, () => !IsBusy && DiscoveredJunctions.Count > 0);

        // Microsoft Store (UWP) & Windows User Folders
        LoadUserFoldersCommand = new AsyncRelayCommand(() => LoadUserFoldersAsync(true), () => !IsBusy);
        RelocateSelectedUserFolderCommand = new AsyncRelayCommand(RelocateSelectedUserFolderAsync, () => !IsBusy && SelectedUserFolder != null);
        LoadUwpAppsCommand = new AsyncRelayCommand(LoadUwpAppsAsync, () => !IsBusy);
        MoveSelectedUwpAppCommand = new AsyncRelayCommand(MoveSelectedUwpAppAsync, () => !IsBusy && SelectedUwpApp != null && !string.IsNullOrWhiteSpace(UwpTargetDrive));

        // Offline Windows OS
        DetectOfflineWindowsCommand = new RelayCommand(DetectOfflineInstalls);
        BrowseOfflineRootCommand = new RelayCommand(BrowseOfflineRoot);
        ScanOfflineAppsCommand = new AsyncRelayCommand(() => ScanOfflineAppsAsync(false), () => !IsBusy && !string.IsNullOrWhiteSpace(OfflineRootPath));
        SizeOfflineAppsCommand = new AsyncRelayCommand(() => ScanOfflineAppsAsync(true), () => !IsBusy && !string.IsNullOrWhiteSpace(OfflineRootPath));
        BrowseOfflineDestCommand = new RelayCommand(BrowseOfflineDest);
        TransferFromOfflineCommand = new AsyncRelayCommand(TransferFromOfflineAsync, () => !IsBusy && SelectedOfflineApp != null);
        BrowseLiveToOfflineSourceCommand = new RelayCommand(BrowseLiveToOfflineSource);
        BrowseLiveToOfflineDestCommand = new RelayCommand(BrowseLiveToOfflineDest);
        TransferToOfflineCommand = new AsyncRelayCommand(TransferToOfflineAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(LiveToOfflineSourcePath) && !string.IsNullOrWhiteSpace(LiveToOfflineDestPath));

        // Backup / Compress / Encrypt
        BrowseBackupSourceCommand = new RelayCommand(BrowseBackupSource);
        BrowseBackupOutputCommand = new RelayCommand(BrowseBackupOutput);
        CreateBackupCommand = new AsyncRelayCommand(CreateBackupAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(BackupSourcePath) && !string.IsNullOrWhiteSpace(BackupArchiveOutputPath));
        BrowseRestoreArchiveCommand = new RelayCommand(BrowseRestoreArchive);
        BrowseRestoreDestCommand = new RelayCommand(BrowseRestoreDest);
        InspectBackupCommand = new AsyncRelayCommand(InspectBackupAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(RestoreArchivePath));
        RestoreBackupCommand = new AsyncRelayCommand(RestoreBackupAsync, () => !IsBusy && !string.IsNullOrWhiteSpace(RestoreArchivePath));

        InitializeDefaults();
    }

    // Navigation
    private string _activeSection = "Dashboard";
    public string ActiveSection
    {
        get => _activeSection;
        set
        {
            if (SetProperty(ref _activeSection, value))
            {
                OnPropertyChanged(nameof(IsDashboardActive));
                OnPropertyChanged(nameof(IsAppsActive));
                OnPropertyChanged(nameof(IsScannerActive));
                OnPropertyChanged(nameof(IsQueueActive));
                OnPropertyChanged(nameof(IsHistoryActive));
                OnPropertyChanged(nameof(IsWindowsAppsActive));
                OnPropertyChanged(nameof(IsOfflineActive));
                OnPropertyChanged(nameof(IsBackupActive));
            }
        }
    }

    public bool IsDashboardActive => ActiveSection == "Dashboard";
    public bool IsAppsActive => ActiveSection == "Apps";
    public bool IsScannerActive => ActiveSection == "Scanner";
    public bool IsQueueActive => ActiveSection == "Queue";
    public bool IsHistoryActive => ActiveSection == "History";
    public bool IsWindowsAppsActive => ActiveSection == "WindowsApps";
    public bool IsOfflineActive => ActiveSection == "Offline";
    public bool IsBackupActive => ActiveSection == "Backup";

    public bool IsAdministrator { get; } = PrivilegeHelper.IsAdministrator();
    public string AdminStatusText => IsAdministrator ? "Administrator" : "Standard User";

    // Collections
    public ObservableCollection<DriveInfoModel> Drives { get; } = new();
    public ObservableCollection<string> DriveFilterOptions { get; } = new();
    public ObservableCollection<string> DriveRoots { get; } = new();
    public ObservableCollection<InstalledAppInfo> InstalledApps { get; } = new();
    public List<InstalledAppInfo> SelectedApps { get; } = new();
    public System.ComponentModel.ICollectionView AppsView { get; }
    public ObservableCollection<CompanionDataFolder> CompanionFolders { get; } = new();
    public ObservableCollection<string> CustomScanFolders { get; } = new();
    public ObservableCollection<SpaceScanEntry> SpaceScanEntries { get; } = new();
    public ObservableCollection<BatchItemViewModel> BatchQueue { get; } = new();
    public ObservableCollection<DriveSpaceProjection> DriveProjections { get; } = new();
    public ObservableCollection<MoveRecordWithHealth> MoveHistory { get; } = new();
    public ObservableCollection<DiscoveredJunction> DiscoveredJunctions { get; } = new();
    public ObservableCollection<KnownUserFolderInfo> UserFolders { get; } = new();
    public ObservableCollection<UwpAppInfo> UwpApps { get; } = new();
    public ObservableCollection<OfflineWindowsInstall> OfflineInstalls { get; } = new();
    public ObservableCollection<OfflineAppInfo> OfflineApps { get; } = new();
    public ObservableCollection<string> ActivityLog { get; } = new();

    // Dashboard stats
    private int _activeMovedCount;
    public int ActiveMovedCount { get => _activeMovedCount; set => SetProperty(ref _activeMovedCount, value); }

    private long _totalMovedBytes;
    public long TotalMovedBytes { get => _totalMovedBytes; set => SetProperty(ref _totalMovedBytes, value); }

    public int QueueCount => BatchQueue.Count;

    // Shared settings
    private string _defaultDestinationRoot = string.Empty;
    public string DefaultDestinationRoot
    {
        get => _defaultDestinationRoot;
        set
        {
            if (SetProperty(ref _defaultDestinationRoot, value))
                SaveSettings();
        }
    }

    private bool _verifyHashes;
    public bool VerifyHashes
    {
        get => _verifyHashes;
        set { if (SetProperty(ref _verifyHashes, value)) SaveSettings(); }
    }

    private bool _continueBatchOnError = true;
    public bool ContinueBatchOnError
    {
        get => _continueBatchOnError;
        set { if (SetProperty(ref _continueBatchOnError, value)) SaveSettings(); }
    }

    private bool _scanStartMenuShortcuts = true;
    public bool ScanStartMenuShortcuts
    {
        get => _scanStartMenuShortcuts;
        set { if (SetProperty(ref _scanStartMenuShortcuts, value)) SaveSettings(); }
    }

    // Quick Move fields
    private string _quickSourcePath = string.Empty;
    public string QuickSourcePath
    {
        get => _quickSourcePath;
        set
        {
            if (SetProperty(ref _quickSourcePath, value))
            {
                if (!string.IsNullOrWhiteSpace(value))
                {
                    string norm = value.Trim().Trim('"');
                    string smartName = DestinationNameHelper.ChooseSmartFolderName(norm, QuickDisplayName);
                    if (string.IsNullOrWhiteSpace(QuickDisplayName))
                        QuickDisplayName = smartName;
                    if (!string.IsNullOrWhiteSpace(DefaultDestinationRoot))
                        QuickDestinationPath = DestinationNameHelper.BuildUniqueDestinationPath(DefaultDestinationRoot, norm, QuickDisplayName, GetReservedQueueDestinations());
                }
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    private string _quickDestinationPath = string.Empty;
    public string QuickDestinationPath { get => _quickDestinationPath; set => SetProperty(ref _quickDestinationPath, value); }

    private string _quickDisplayName = string.Empty;
    public string QuickDisplayName { get => _quickDisplayName; set => SetProperty(ref _quickDisplayName, value); }

    private string _quickSafetyReport = string.Empty;
    public string QuickSafetyReport { get => _quickSafetyReport; set => SetProperty(ref _quickSafetyReport, value); }

    private bool _hasQuickLockingProcesses;
    public bool HasQuickLockingProcesses { get => _hasQuickLockingProcesses; set => SetProperty(ref _hasQuickLockingProcesses, value); }

    // Installed Apps Filters & Selection
    private string _appSearchFilter = string.Empty;
    public string AppSearchFilter
    {
        get => _appSearchFilter;
        set { if (SetProperty(ref _appSearchFilter, value)) AppsView.Refresh(); }
    }

    private string _appDriveFilter = "All Drives";
    public string AppDriveFilter
    {
        get => _appDriveFilter;
        set { if (SetProperty(ref _appDriveFilter, value)) AppsView.Refresh(); }
    }

    private string _appSourceFilter = "All";
    public string AppSourceFilter
    {
        get => _appSourceFilter;
        set { if (SetProperty(ref _appSourceFilter, value)) AppsView.Refresh(); }
    }

    public string[] MinSizeFilterOptions { get; } = ["Any Size", ">= 100 MB", ">= 1 GB", ">= 10 GB"];
    private string _appMinSizeFilter = "Any Size";
    public string AppMinSizeFilter
    {
        get => _appMinSizeFilter;
        set { if (SetProperty(ref _appMinSizeFilter, value)) AppsView.Refresh(); }
    }

    private InstalledAppInfo? _selectedApp;
    public InstalledAppInfo? SelectedApp { get => _selectedApp; set => SetProperty(ref _selectedApp, value); }

    private CompanionDataFolder? _selectedCompanion;
    public CompanionDataFolder? SelectedCompanion { get => _selectedCompanion; set => SetProperty(ref _selectedCompanion, value); }

    private string? _selectedCustomScanFolder;
    public string? SelectedCustomScanFolder { get => _selectedCustomScanFolder; set => SetProperty(ref _selectedCustomScanFolder, value); }

    // Space Scanner
    private string _spaceScanPath = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    public string SpaceScanPath { get => _spaceScanPath; set => SetProperty(ref _spaceScanPath, value); }

    private SpaceScanEntry? _selectedScanEntry;
    public SpaceScanEntry? SelectedScanEntry { get => _selectedScanEntry; set => SetProperty(ref _selectedScanEntry, value); }

    public string ProgramFilesPath { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    public string ProgramFilesX86Path { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
    public string LocalAppDataPath { get; } = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    public string AppDataPath { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

    // Batch Queue
    private BatchItemViewModel? _selectedBatchItem;
    public BatchItemViewModel? SelectedBatchItem { get => _selectedBatchItem; set => SetProperty(ref _selectedBatchItem, value); }

    // History & Junction Repair
    private MoveRecordWithHealth? _selectedHistoryItem;
    public MoveRecordWithHealth? SelectedHistoryItem { get => _selectedHistoryItem; set => SetProperty(ref _selectedHistoryItem, value); }

    private string _junctionScanRoot = @"C:\";
    public string JunctionScanRoot { get => _junctionScanRoot; set => SetProperty(ref _junctionScanRoot, value); }

    private DiscoveredJunction? _selectedDiscoveredJunction;
    public DiscoveredJunction? SelectedDiscoveredJunction { get => _selectedDiscoveredJunction; set => SetProperty(ref _selectedDiscoveredJunction, value); }

    private string _remapOldDrive = "F";
    public string RemapOldDrive { get => _remapOldDrive; set => SetProperty(ref _remapOldDrive, value); }

    private string _remapNewDrive = "G";
    public string RemapNewDrive { get => _remapNewDrive; set => SetProperty(ref _remapNewDrive, value); }

    // UWP & User Folders
    private KnownUserFolderInfo? _selectedUserFolder;
    public KnownUserFolderInfo? SelectedUserFolder { get => _selectedUserFolder; set => SetProperty(ref _selectedUserFolder, value); }

    private UwpAppInfo? _selectedUwpApp;
    public UwpAppInfo? SelectedUwpApp { get => _selectedUwpApp; set => SetProperty(ref _selectedUwpApp, value); }

    private string _uwpTargetDrive = string.Empty;
    public string UwpTargetDrive { get => _uwpTargetDrive; set => SetProperty(ref _uwpTargetDrive, value); }

    // Offline Windows OS
    private OfflineWindowsInstall? _selectedOfflineInstall;
    public OfflineWindowsInstall? SelectedOfflineInstall
    {
        get => _selectedOfflineInstall;
        set
        {
            if (SetProperty(ref _selectedOfflineInstall, value) && value != null)
                OfflineRootPath = value.RootPath;
        }
    }

    private string _offlineRootPath = string.Empty;
    public string OfflineRootPath { get => _offlineRootPath; set => SetProperty(ref _offlineRootPath, value); }

    private OfflineAppInfo? _selectedOfflineApp;
    public OfflineAppInfo? SelectedOfflineApp
    {
        get => _selectedOfflineApp;
        set
        {
            if (SetProperty(ref _selectedOfflineApp, value) && value != null && !string.IsNullOrWhiteSpace(DefaultDestinationRoot))
            {
                OfflineTransferDestPath = DestinationNameHelper.BuildUniqueDestinationPath(DefaultDestinationRoot, value.FullPath, value.Name);
                OfflineBootTargetPath = OfflineTransferDestPath;
            }
        }
    }

    private string _offlineTransferDestPath = string.Empty;
    public string OfflineTransferDestPath { get => _offlineTransferDestPath; set => SetProperty(ref _offlineTransferDestPath, value); }

    private bool _offlineMoveInsteadOfCopy;
    public bool OfflineMoveInsteadOfCopy { get => _offlineMoveInsteadOfCopy; set => SetProperty(ref _offlineMoveInsteadOfCopy, value); }

    private bool _offlineCreateJunction;
    public bool OfflineCreateJunction { get => _offlineCreateJunction; set => SetProperty(ref _offlineCreateJunction, value); }

    private string _offlineBootTargetPath = string.Empty;
    public string OfflineBootTargetPath { get => _offlineBootTargetPath; set => SetProperty(ref _offlineBootTargetPath, value); }

    private string _liveToOfflineSourcePath = string.Empty;
    public string LiveToOfflineSourcePath { get => _liveToOfflineSourcePath; set => SetProperty(ref _liveToOfflineSourcePath, value); }

    private string _liveToOfflineDestPath = string.Empty;
    public string LiveToOfflineDestPath { get => _liveToOfflineDestPath; set => SetProperty(ref _liveToOfflineDestPath, value); }

    private bool _liveToOfflineLeaveJunction;
    public bool LiveToOfflineLeaveJunction { get => _liveToOfflineLeaveJunction; set => SetProperty(ref _liveToOfflineLeaveJunction, value); }

    // Backup / Compress / Encrypt
    private string _backupSourcePath = string.Empty;
    public string BackupSourcePath { get => _backupSourcePath; set => SetProperty(ref _backupSourcePath, value); }

    private string _backupArchiveOutputPath = string.Empty;
    public string BackupArchiveOutputPath { get => _backupArchiveOutputPath; set => SetProperty(ref _backupArchiveOutputPath, value); }

    private string _backupDisplayName = string.Empty;
    public string BackupDisplayName { get => _backupDisplayName; set => SetProperty(ref _backupDisplayName, value); }

    public string[] CompressionLevelOptions { get; } = ["Optimal", "Fastest", "SmallestSize", "NoCompression"];
    private string _backupCompressionLevel = "Optimal";
    public string BackupCompressionLevel { get => _backupCompressionLevel; set => SetProperty(ref _backupCompressionLevel, value); }

    public string BackupPassword { get; set; } = string.Empty;

    private string _restoreArchivePath = string.Empty;
    public string RestoreArchivePath { get => _restoreArchivePath; set => SetProperty(ref _restoreArchivePath, value); }

    private string _restoreDestinationPath = string.Empty;
    public string RestoreDestinationPath { get => _restoreDestinationPath; set => SetProperty(ref _restoreDestinationPath, value); }

    private bool _restoreOverwriteExisting;
    public bool RestoreOverwriteExisting { get => _restoreOverwriteExisting; set => SetProperty(ref _restoreOverwriteExisting, value); }

    public string RestorePassword { get; set; } = string.Empty;

    private string _backupReportText = string.Empty;
    public string BackupReportText { get => _backupReportText; set => SetProperty(ref _backupReportText, value); }

    // Global busy / progress / speed / log
    private bool _isBusy;
    public bool IsBusy
    {
        get => _isBusy;
        set { if (SetProperty(ref _isBusy, value)) RelayCommand.RaiseCanExecuteChanged(); }
    }

    private double _progressPercent;
    public double ProgressPercent { get => _progressPercent; set => SetProperty(ref _progressPercent, value); }

    private string _statusMessage = "Ready";
    public string StatusMessage { get => _statusMessage; set => SetProperty(ref _statusMessage, value); }

    private string _speedEtaText = string.Empty;
    public string SpeedEtaText { get => _speedEtaText; set => SetProperty(ref _speedEtaText, value); }

    private string _phaseLabel = "Idle";
    public string PhaseLabel { get => _phaseLabel; set => SetProperty(ref _phaseLabel, value); }

    private bool _isLogExpanded;
    public bool IsLogExpanded { get => _isLogExpanded; set => SetProperty(ref _isLogExpanded, value); }

    // Commands
    public RelayCommand SelectSectionCommand { get; }
    public AsyncRelayCommand RefreshAllCommand { get; }
    public RelayCommand RestartAsAdminCommand { get; }
    public RelayCommand CancelActiveOperationCommand { get; }
    public RelayCommand ToggleLogCommand { get; }

    public RelayCommand BrowseQuickSourceCommand { get; }
    public RelayCommand BrowseQuickDestCommand { get; }
    public RelayCommand BrowseDefaultDestRootCommand { get; }
    public AsyncRelayCommand CheckQuickMoveCommand { get; }
    public AsyncRelayCommand CloseQuickLocksCommand { get; }
    public RelayCommand AddQuickToQueueCommand { get; }
    public AsyncRelayCommand RunQuickMoveCommand { get; }
    public RelayCommand SendQuickToBackupCommand { get; }

    public AsyncRelayCommand ScanAppsCommand { get; }
    public AsyncRelayCommand CalculateAppSizesCommand { get; }
    public RelayCommand QueueSelectedAppsCommand { get; }
    public RelayCommand OpenSelectedAppFolderCommand { get; }
    public AsyncRelayCommand FindCompanionsCommand { get; }
    public RelayCommand QueueSelectedCompanionCommand { get; }
    public RelayCommand AddCustomScanFolderCommand { get; }
    public RelayCommand RemoveCustomScanFolderCommand { get; }
    public RelayCommand SetSourceFilterCommand { get; }
    public RelayCommand BackupSelectedAppCommand { get; }

    public RelayCommand BrowseScanPathCommand { get; }
    public AsyncRelayCommand RunSpaceScanCommand { get; }
    public AsyncRelayCommand ScanDriveCommand { get; }
    public AsyncRelayCommand ScanPresetPathCommand { get; }
    public AsyncRelayCommand SpaceScanUpCommand { get; }
    public AsyncRelayCommand DrillDownScanEntryCommand { get; }
    public RelayCommand QueueSelectedScanEntryCommand { get; }
    public RelayCommand BackupSelectedScanEntryCommand { get; }

    public AsyncRelayCommand RunBatchQueueCommand { get; }
    public AsyncRelayCommand DryRunBatchQueueCommand { get; }
    public RelayCommand RemoveSelectedBatchItemCommand { get; }
    public RelayCommand ClearCompletedBatchItemsCommand { get; }

    public RelayCommand RefreshHistoryCommand { get; }
    public AsyncRelayCommand RestoreSelectedHistoryCommand { get; }
    public AsyncRelayCommand DryRunRestoreHistoryCommand { get; }
    public RelayCommand OpenHistoryOriginalCommand { get; }
    public RelayCommand OpenHistoryTargetCommand { get; }
    public RelayCommand BrowseJunctionScanPathCommand { get; }
    public AsyncRelayCommand ScanJunctionsCommand { get; }
    public RelayCommand RelinkSelectedJunctionCommand { get; }
    public RelayCommand BulkRemapJunctionDriveCommand { get; }

    public AsyncRelayCommand LoadUserFoldersCommand { get; }
    public AsyncRelayCommand RelocateSelectedUserFolderCommand { get; }
    public AsyncRelayCommand LoadUwpAppsCommand { get; }
    public AsyncRelayCommand MoveSelectedUwpAppCommand { get; }

    public RelayCommand DetectOfflineWindowsCommand { get; }
    public RelayCommand BrowseOfflineRootCommand { get; }
    public AsyncRelayCommand ScanOfflineAppsCommand { get; }
    public AsyncRelayCommand SizeOfflineAppsCommand { get; }
    public RelayCommand BrowseOfflineDestCommand { get; }
    public AsyncRelayCommand TransferFromOfflineCommand { get; }
    public RelayCommand BrowseLiveToOfflineSourceCommand { get; }
    public RelayCommand BrowseLiveToOfflineDestCommand { get; }
    public AsyncRelayCommand TransferToOfflineCommand { get; }

    public RelayCommand BrowseBackupSourceCommand { get; }
    public RelayCommand BrowseBackupOutputCommand { get; }
    public AsyncRelayCommand CreateBackupCommand { get; }
    public RelayCommand BrowseRestoreArchiveCommand { get; }
    public RelayCommand BrowseRestoreDestCommand { get; }
    public AsyncRelayCommand InspectBackupCommand { get; }
    public AsyncRelayCommand RestoreBackupCommand { get; }

    private void InitializeDefaults()
    {
        _settings = _settingsStore.Load();
        _verifyHashes = _settings.VerifyHashesByDefault;
        _continueBatchOnError = _settings.ContinueBatchOnError;
        _scanStartMenuShortcuts = _settings.ScanStartMenuShortcuts;
        foreach (string folder in _settings.CustomScanFolders)
            CustomScanFolders.Add(folder);

        LoadDrives();
        LoadHistory();
        DetectOfflineInstalls();

        if (!string.IsNullOrWhiteSpace(_settings.DefaultDestinationRoot))
        {
            _defaultDestinationRoot = _settings.DefaultDestinationRoot;
        }
        else
        {
            var secondary = Drives
                .Where(d => !d.Name.StartsWith("C:", StringComparison.OrdinalIgnoreCase) && d.IsNtfs)
                .OrderByDescending(d => d.FreeBytes)
                .FirstOrDefault();

            _defaultDestinationRoot = secondary != null
                ? Path.Combine(secondary.Name, "MovedApps")
                : @"D:\MovedApps";
        }
        OnPropertyChanged(nameof(DefaultDestinationRoot));

        UwpTargetDrive = DriveRoots.FirstOrDefault(r => !r.StartsWith("C:", StringComparison.OrdinalIgnoreCase)) ?? @"D:\";
        Log($"AppMover started ({AdminStatusText}). History: {_historyStore.StoreFilePath}");
    }

    private void SaveSettings()
    {
        _settings.DefaultDestinationRoot = DefaultDestinationRoot;
        _settings.VerifyHashesByDefault = VerifyHashes;
        _settings.ContinueBatchOnError = ContinueBatchOnError;
        _settings.ScanStartMenuShortcuts = ScanStartMenuShortcuts;
        _settings.CustomScanFolders = CustomScanFolders.ToList();
        _settingsStore.Save(_settings);
    }

    public async Task RefreshAllAsync()
    {
        LoadDrives();
        LoadHistory();
        await LoadUserFoldersAsync(false);
        await LoadInstalledAppsAsync(calculateExactSizes: false);
    }

    private void LoadDrives()
    {
        Drives.Clear();
        DriveFilterOptions.Clear();
        DriveRoots.Clear();
        DriveFilterOptions.Add("All Drives");

        foreach (var d in _fsScanner.GetDrives())
        {
            Drives.Add(d);
            DriveFilterOptions.Add(d.Name);
            DriveRoots.Add(d.Name);
        }

        UpdateDriveProjections();
    }

    private void LoadHistory()
    {
        MoveHistory.Clear();
        var items = _historyStore.GetAllWithHealth();
        foreach (var item in items)
            MoveHistory.Add(item);

        var active = items.Where(i => i.Record.Status == MoveRecordStatus.Active).ToList();
        ActiveMovedCount = active.Count;
        TotalMovedBytes = active.Sum(i => i.Record.SizeBytes);
    }

    private async Task LoadInstalledAppsAsync(bool calculateExactSizes)
    {
        using var cts = BeginOperation(calculateExactSizes ? "Calculating exact app sizes..." : "Scanning installed apps & games...");
        try
        {
            var progress = new Progress<string>(msg => StatusMessage = msg);
            var apps = await _appScanner.ScanInstalledAppsAsync(
                calculateExactSizes,
                progress,
                cts.Token,
                customScanFolders: CustomScanFolders.ToList(),
                scanStartMenuShortcuts: ScanStartMenuShortcuts);

            InstalledApps.Clear();
            foreach (var app in apps)
                InstalledApps.Add(app);

            AppsView.Refresh();
            StatusMessage = $"Found {apps.Count} installed desktop apps & games.";
            Log(StatusMessage);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "App scan cancelled.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"App scan error: {ex.Message}";
            Log(StatusMessage);
        }
        finally
        {
            EndOperation();
        }
    }

    private async Task RunQuickSafetyCheckAsync()
    {
        using var cts = BeginOperation("Running pre-flight safety check...");
        try
        {
            var check = await _validator.ValidateMoveAsync(QuickSourcePath, QuickDestinationPath, cts.Token);
            _lastQuickLockingProcesses = check.LockingProcesses.ToList();
            HasQuickLockingProcesses = _lastQuickLockingProcesses.Count > 0;

            var lines = new List<string>
            {
                $"Size: {FormatHelper.FormatBytes(check.EstimatedBytes)} ({check.EstimatedFileCount:N0} files) | Dest Free: {FormatHelper.FormatBytes(check.DestinationFreeBytes)}"
            };
            foreach (var err in check.Errors) lines.Add($"[BLOCK] {err}");
            foreach (var proc in check.LockingProcesses) lines.Add($"[LOCK]  {proc.ProcessName} (PID {proc.ProcessId}) — {proc.Reason}");
            foreach (var warn in check.Warnings) lines.Add($"[WARN]  {warn}");
            if (check.IsSafe) lines.Add("[OK]    All safety checks passed. Ready to move.");

            QuickSafetyReport = string.Join(Environment.NewLine, lines);
            StatusMessage = check.IsSafe ? "Safety check passed." : "Safety check found blocking issues.";
            Log($"Safety check for '{QuickSourcePath}': {StatusMessage}");
        }
        catch (Exception ex)
        {
            QuickSafetyReport = $"Check failed: {ex.Message}";
        }
        finally
        {
            EndOperation();
        }
    }

    private async Task CloseQuickLockingProcessesAsync()
    {
        if (_lastQuickLockingProcesses.Count == 0)
            return;

        string list = string.Join("\n", _lastQuickLockingProcesses.Select(p => $"• {p.ProcessName} (PID {p.ProcessId})"));
        var choice = MessageBox.Show(
            $"Attempt to close these locking processes?\n\n{list}\n\nClick YES to close gracefully (force-closing if unresponsive), or NO to cancel.",
            "Close Locking Processes",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (choice != MessageBoxResult.Yes)
            return;

        using var cts = BeginOperation("Closing locking processes...");
        try
        {
            var (closed, failures) = await RestartManager.CloseProcessesAsync(
                _lastQuickLockingProcesses.Select(p => p.ProcessId),
                forceKillIfStillRunning: true,
                cancellationToken: cts.Token);

            Log($"Closed {closed} locking process(es)." + (failures.Count > 0 ? " Notes: " + string.Join("; ", failures) : ""));
        }
        finally
        {
            EndOperation();
        }

        await RunQuickSafetyCheckAsync();
    }

    private async Task RunQuickMoveAsync()
    {
        if (string.IsNullOrWhiteSpace(QuickSourcePath) || string.IsNullOrWhiteSpace(QuickDestinationPath))
            return;

        var confirm = MessageBox.Show(
            $"Move folder:\n  {QuickSourcePath}\n\nTo:\n  {QuickDestinationPath}\n\nAn NTFS junction will be created at the original location so shortcuts and registry entries continue working.",
            "Confirm Move",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
            return;

        using var cts = BeginOperation($"Moving '{QuickDisplayName}'...");
        try
        {
            var result = await _engine.MoveAsync(
                QuickSourcePath,
                QuickDestinationPath,
                QuickDisplayName,
                dryRun: false,
                verifyHashes: VerifyHashes,
                progress: CreateMoveProgress(),
                cancellationToken: cts.Token);

            if (result.SafetyCheck != null)
            {
                _lastQuickLockingProcesses = result.SafetyCheck.LockingProcesses.ToList();
                HasQuickLockingProcesses = _lastQuickLockingProcesses.Count > 0;
            }

            QuickSafetyReport = result.Message;
            StatusMessage = result.Message;
            Log(result.Message);

            LoadDrives();
            LoadHistory();
        }
        finally
        {
            EndOperation();
        }
    }

    private void AddQuickToQueue()
    {
        if (string.IsNullOrWhiteSpace(QuickSourcePath))
            return;

        string dest = string.IsNullOrWhiteSpace(QuickDestinationPath)
            ? DestinationNameHelper.BuildUniqueDestinationPath(DefaultDestinationRoot, QuickSourcePath, QuickDisplayName, GetReservedQueueDestinations())
            : QuickDestinationPath;

        string label = string.IsNullOrWhiteSpace(QuickDisplayName)
            ? DestinationNameHelper.ChooseSmartFolderName(FormatHelper.NormalizePath(QuickSourcePath), null)
            : QuickDisplayName;

        EnqueueMove(QuickSourcePath, dest, label, null);
        ActiveSection = "Queue";
    }

    public void UpdateSelectedApps(IEnumerable<InstalledAppInfo> selected)
    {
        SelectedApps.Clear();
        SelectedApps.AddRange(selected);
        RelayCommand.RaiseCanExecuteChanged();
    }

    private void QueueSelectedApps()
    {
        var targets = SelectedApps.Count > 0
            ? SelectedApps.Where(a => !a.IsAlreadyMoved).ToList()
            : (SelectedApp != null && !SelectedApp.IsAlreadyMoved ? [SelectedApp] : new List<InstalledAppInfo>());

        int added = 0;
        foreach (var app in targets)
        {
            string dest = DestinationNameHelper.BuildUniqueDestinationPath(
                DefaultDestinationRoot,
                app.InstallLocation,
                app.Name,
                GetReservedQueueDestinations());
            if (EnqueueMove(app.InstallLocation, dest, app.Name, app.SizeBytes))
                added++;
        }

        if (added > 0)
            StatusMessage = $"Queued {added} app(s) with collision-free destination names.";
    }

    private async Task FindCompanionsForSelectedAppAsync()
    {
        if (SelectedApp == null)
            return;

        using var cts = BeginOperation($"Finding data/cache/model folders for '{SelectedApp.Name}'...");
        try
        {
            var found = await _companionFinder.FindCompanionsAsync(SelectedApp, cts.Token);
            CompanionFolders.Clear();
            foreach (var item in found)
                CompanionFolders.Add(item);

            StatusMessage = found.Count > 0
                ? $"Found {found.Count} accompanying data folder(s) for '{SelectedApp.Name}' ({FormatHelper.FormatBytes(found.Sum(f => f.SizeBytes))})."
                : $"No accompanying data folders found for '{SelectedApp.Name}'.";
            Log(StatusMessage);
        }
        finally
        {
            EndOperation();
        }
    }

    private void QueueSelectedCompanion()
    {
        if (SelectedCompanion == null || SelectedCompanion.IsJunction)
            return;

        string label = $"{SelectedCompanion.Name} ({SelectedCompanion.Category})";
        string dest = DestinationNameHelper.BuildUniqueDestinationPath(
            DefaultDestinationRoot,
            SelectedCompanion.FullPath,
            SelectedCompanion.Name + "_Data",
            GetReservedQueueDestinations());
        EnqueueMove(SelectedCompanion.FullPath, dest, label, SelectedCompanion.SizeBytes);
    }

    private void AddCustomScanFolder()
    {
        var dialog = new OpenFolderDialog { Title = "Add a custom folder to scan for installed apps/games" };
        if (dialog.ShowDialog() == true)
        {
            string norm = FormatHelper.NormalizePath(dialog.FolderName);
            if (!CustomScanFolders.Any(c => FormatHelper.PathsEqual(c, norm)))
            {
                CustomScanFolders.Add(norm);
                SaveSettings();
                Log($"Added custom scan folder: {norm}");
            }
        }
    }

    private void RemoveSelectedCustomScanFolder()
    {
        if (string.IsNullOrWhiteSpace(SelectedCustomScanFolder))
            return;
        CustomScanFolders.Remove(SelectedCustomScanFolder);
        SaveSettings();
    }

    private void QueueSelectedScanEntry()
    {
        if (SelectedScanEntry == null || SelectedScanEntry.IsJunction)
            return;

        string dest = DestinationNameHelper.BuildUniqueDestinationPath(
            DefaultDestinationRoot,
            SelectedScanEntry.FullPath,
            SelectedScanEntry.Name,
            GetReservedQueueDestinations());
        EnqueueMove(SelectedScanEntry.FullPath, dest, SelectedScanEntry.Name, SelectedScanEntry.SizeBytes);
    }

    private IEnumerable<string> GetReservedQueueDestinations() =>
        BatchQueue.Select(b => b.DestinationPath);

    private bool EnqueueMove(string sourcePath, string destPath, string displayName, long? estimatedBytes)
    {
        string normSrc = FormatHelper.NormalizePath(sourcePath);
        if (BatchQueue.Any(b => FormatHelper.PathsEqual(b.SourcePath, normSrc)))
        {
            StatusMessage = $"'{displayName}' is already in the batch queue.";
            return false;
        }

        var item = new BatchMoveItem
        {
            DisplayName = displayName,
            SourcePath = normSrc,
            DestinationPath = FormatHelper.NormalizePath(destPath),
            EstimatedBytes = estimatedBytes
        };
        BatchQueue.Add(new BatchItemViewModel(item));
        OnPropertyChanged(nameof(QueueCount));
        UpdateDriveProjections();
        Log($"Queued '{displayName}': {normSrc} -> {item.DestinationPath}");
        return true;
    }

    private void UpdateDriveProjections()
    {
        DriveProjections.Clear();
        var projections = AppMoveEngine.CalculateSpaceProjections(BatchQueue.Select(b => b.Model), Drives);
        foreach (var p in projections)
            DriveProjections.Add(p);
    }

    private async Task RunSpaceScanAsync()
    {
        if (!Directory.Exists(SpaceScanPath))
        {
            StatusMessage = $"Folder does not exist: {SpaceScanPath}";
            return;
        }

        using var cts = BeginOperation($"Scanning space usage in '{SpaceScanPath}'...");
        try
        {
            var results = await _fsScanner.ScanSubfoldersAsync(SpaceScanPath, maxResults: 100, new Progress<string>(m => StatusMessage = m), cts.Token);
            SpaceScanEntries.Clear();
            foreach (var entry in results)
                SpaceScanEntries.Add(entry);

            StatusMessage = $"Scanned {results.Count} subfolder(s) in '{SpaceScanPath}'.";
            Log(StatusMessage);
        }
        catch (OperationCanceledException) { StatusMessage = "Space scan cancelled."; }
        catch (Exception ex) { StatusMessage = $"Space scan error: {ex.Message}"; Log(StatusMessage); }
        finally { EndOperation(); }
    }

    private async Task SpaceScanUpAsync()
    {
        string? parent = Path.GetDirectoryName(SpaceScanPath.TrimEnd('\\', '/'));
        if (!string.IsNullOrWhiteSpace(parent) && Directory.Exists(parent))
        {
            SpaceScanPath = parent;
            await RunSpaceScanAsync();
        }
    }

    private async Task DrillDownSelectedScanEntryAsync()
    {
        if (SelectedScanEntry == null || SelectedScanEntry.IsJunction)
            return;
        SpaceScanPath = SelectedScanEntry.FullPath;
        await RunSpaceScanAsync();
    }

    private async Task ExecuteBatchQueueAsync(bool dryRun)
    {
        if (BatchQueue.Count == 0)
            return;

        if (!dryRun)
        {
            int pendingCount = BatchQueue.Count(i => i.Status is BatchItemStatus.Pending or BatchItemStatus.DryRunPassed or BatchItemStatus.Failed);
            var confirm = MessageBox.Show(
                $"Run batch move for {pendingCount} queued item(s)?\nEach folder will be copied, verified, swapped atomically, and replaced with an NTFS junction.",
                "Confirm Batch Move",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (confirm != MessageBoxResult.Yes)
                return;
        }

        foreach (var vm in BatchQueue)
        {
            if (vm.Status is BatchItemStatus.DryRunPassed or BatchItemStatus.Failed or BatchItemStatus.Cancelled)
            {
                vm.Status = BatchItemStatus.Pending;
                vm.ProgressPercent = 0;
                vm.StatusMessage = "Queued";
            }
        }

        using var cts = BeginOperation(dryRun ? "Running batch dry run..." : "Running batch move queue...");
        try
        {
            var models = BatchQueue.Select(v => v.Model).ToList();
            var map = BatchQueue.ToDictionary(v => v.Model.Id);

            var summary = await _batchRunner.RunAsync(
                models,
                dryRun: dryRun,
                verifyHashes: VerifyHashes,
                continueOnError: ContinueBatchOnError,
                onItemProgress: (model, p) =>
                {
                    Application.Current.Dispatcher.Invoke(() =>
                    {
                        if (map.TryGetValue(model.Id, out var vm))
                            vm.RefreshFromModel();
                        PhaseLabel = p.Phase.ToString();
                        ProgressPercent = p.PercentComplete;
                        SpeedEtaText = p.SpeedAndEtaSummary;
                        StatusMessage = $"[{model.DisplayName}] {p.Message}";
                    });
                },
                onItemStateChanged: model =>
                {
                    Application.Current.Dispatcher.Invoke(() =>
                    {
                        if (map.TryGetValue(model.Id, out var vm))
                            vm.RefreshFromModel();
                        Log($"[{model.Status}] {model.DisplayName}: {model.StatusMessage}");
                    });
                },
                cancellationToken: cts.Token);

            StatusMessage = dryRun
                ? $"Batch dry run complete: {summary.Succeeded} ready, {summary.Failed} blocked."
                : $"Batch move complete: {summary.Succeeded} moved, {summary.Failed} failed, {summary.Skipped} skipped.";
            Log(StatusMessage);

            LoadDrives();
            LoadHistory();
            UpdateDriveProjections();
        }
        finally
        {
            EndOperation();
        }
    }

    private void RemoveSelectedBatchItem()
    {
        if (SelectedBatchItem == null) return;
        BatchQueue.Remove(SelectedBatchItem);
        OnPropertyChanged(nameof(QueueCount));
        UpdateDriveProjections();
    }

    private void ClearCompletedBatchItems()
    {
        foreach (var item in BatchQueue.Where(i => i.Status == BatchItemStatus.Completed).ToList())
            BatchQueue.Remove(item);
        OnPropertyChanged(nameof(QueueCount));
        UpdateDriveProjections();
    }

    private async Task RestoreSelectedHistoryAsync(bool dryRun)
    {
        if (SelectedHistoryItem == null || !SelectedHistoryItem.CanRestore)
            return;

        var record = SelectedHistoryItem.Record;
        if (!dryRun)
        {
            var confirm = MessageBox.Show(
                $"Restore '{record.DisplayName}' back to its original location?\n\nFrom: {record.DestinationPath}\nBack to: {record.OriginalPath}",
                "Confirm 1-Click Restore",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) return;
        }

        using var cts = BeginOperation(dryRun ? $"Dry-run restore '{record.DisplayName}'..." : $"Restoring '{record.DisplayName}'...");
        try
        {
            var result = await _engine.RestoreAsync(record, dryRun, VerifyHashes, CreateMoveProgress(), cts.Token);
            StatusMessage = result.Message;
            Log(result.Message);

            if (dryRun)
                MessageBox.Show(result.Message, "Restore Dry Run", MessageBoxButton.OK, result.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);

            LoadDrives();
            LoadHistory();
        }
        finally { EndOperation(); }
    }

    // Junction Scanner & Repair
    private void BrowseJunctionScanPath()
    {
        var dialog = new OpenFolderDialog { Title = "Select drive or folder to scan for NTFS junctions" };
        if (dialog.ShowDialog() == true)
            JunctionScanRoot = dialog.FolderName;
    }

    private async Task ScanJunctionsAsync()
    {
        using var cts = BeginOperation($"Scanning NTFS junctions under '{JunctionScanRoot}'...");
        try
        {
            var found = await _junctionService.ScanJunctionsAsync(JunctionScanRoot, maxDepth: 4, new Progress<string>(m => StatusMessage = m), cts.Token);
            DiscoveredJunctions.Clear();
            foreach (var j in found)
                DiscoveredJunctions.Add(j);

            int broken = found.Count(j => !j.IsTargetValid);
            StatusMessage = $"Found {found.Count} NTFS junction(s) ({broken} broken).";
            Log(StatusMessage);
        }
        catch (OperationCanceledException) { StatusMessage = "Junction scan cancelled."; }
        finally { EndOperation(); }
    }

    private void RelinkSelectedJunction()
    {
        if (SelectedDiscoveredJunction == null) return;
        var dialog = new OpenFolderDialog { Title = $"Select new target folder for '{SelectedDiscoveredJunction.JunctionPath}'" };
        if (dialog.ShowDialog() != true) return;

        var res = _junctionService.RelinkJunction(SelectedDiscoveredJunction.JunctionPath, dialog.FolderName);
        StatusMessage = res.Message;
        Log(res.Message);
        MessageBox.Show(res.Message, "Re-Link Junction", MessageBoxButton.OK, res.Success ? MessageBoxImage.Information : MessageBoxImage.Error);
        LoadHistory();
    }

    private void BulkRemapJunctionDrive()
    {
        if (string.IsNullOrWhiteSpace(RemapOldDrive) || string.IsNullOrWhiteSpace(RemapNewDrive))
            return;

        char oldL = RemapOldDrive.Trim()[0];
        char newL = RemapNewDrive.Trim()[0];
        var confirm = MessageBox.Show(
            $"Remap all discovered junctions pointing to {char.ToUpperInvariant(oldL)}:\\ -> {char.ToUpperInvariant(newL)}:\\ (only when the new path exists)?",
            "Bulk Drive Letter Remap",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        var (repaired, skipped, messages) = _junctionService.BulkRemapDriveLetter(DiscoveredJunctions, oldL, newL);
        foreach (string m in messages) Log(m);
        StatusMessage = $"Bulk remap finished: {repaired} repaired, {skipped} skipped.";
        MessageBox.Show(StatusMessage, "Bulk Drive Remap", MessageBoxButton.OK, MessageBoxImage.Information);
        LoadHistory();
    }

    // Microsoft Store (UWP) & Windows User Folders
    private async Task LoadUserFoldersAsync(bool calculateSizes)
    {
        var folders = await _uwpAndFolders.GetKnownUserFoldersAsync(calculateSizes);
        UserFolders.Clear();
        foreach (var f in folders)
            UserFolders.Add(f);
        if (calculateSizes)
            StatusMessage = "Updated Windows user folder sizes.";
    }

    private async Task RelocateSelectedUserFolderAsync()
    {
        if (SelectedUserFolder == null) return;
        var dialog = new OpenFolderDialog { Title = $"Select new parent or destination folder for Windows '{SelectedUserFolder.DisplayName}'" };
        if (dialog.ShowDialog() != true) return;

        string targetPath = Path.GetFileName(dialog.FolderName.TrimEnd('\\')).Equals(SelectedUserFolder.DisplayName, StringComparison.OrdinalIgnoreCase)
            ? dialog.FolderName
            : Path.Combine(dialog.FolderName, SelectedUserFolder.DisplayName);

        var confirm = MessageBox.Show(
            $"Relocate your Windows '{SelectedUserFolder.DisplayName}' folder?\n\nFrom: {SelectedUserFolder.CurrentPath}\nTo:   {targetPath}\n\nFiles will be copied safely and Windows Shell will be updated natively.",
            "Confirm User Folder Relocation",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        using var cts = BeginOperation($"Relocating Windows '{SelectedUserFolder.DisplayName}'...");
        try
        {
            var res = await _uwpAndFolders.RelocateKnownUserFolderAsync(SelectedUserFolder, targetPath, true, CreateMoveProgress(), cts.Token);
            StatusMessage = res.Message;
            Log(res.Message);
            MessageBox.Show(res.Message, "User Folder Relocation", MessageBoxButton.OK, res.Success ? MessageBoxImage.Information : MessageBoxImage.Error);
            await LoadUserFoldersAsync(false);
            LoadDrives();
        }
        finally { EndOperation(); }
    }

    private async Task LoadUwpAppsAsync()
    {
        using var cts = BeginOperation("Loading movable Microsoft Store / UWP apps...");
        try
        {
            var (apps, err) = await _uwpAndFolders.ListMovableUwpAppsAsync(cts.Token);
            UwpApps.Clear();
            foreach (var a in apps) UwpApps.Add(a);

            StatusMessage = string.IsNullOrWhiteSpace(err)
                ? $"Found {apps.Count} Microsoft Store / UWP app(s)."
                : $"Store app scan error: {err}";
            Log(StatusMessage);
        }
        finally { EndOperation(); }
    }

    private async Task MoveSelectedUwpAppAsync()
    {
        if (SelectedUwpApp == null || string.IsNullOrWhiteSpace(UwpTargetDrive)) return;

        var confirm = MessageBox.Show(
            $"Move Microsoft Store app '{SelectedUwpApp.Name}' to drive {UwpTargetDrive} using Windows native Appx move?",
            "Confirm Store App Move",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        using var cts = BeginOperation($"Moving Store app '{SelectedUwpApp.Name}' to {UwpTargetDrive}...");
        try
        {
            var res = await _uwpAndFolders.MoveUwpAppToDriveAsync(SelectedUwpApp.PackageFullName, UwpTargetDrive, CreateMoveProgress(), cts.Token);
            StatusMessage = res.Message;
            Log(res.Message);
            MessageBox.Show(res.Message, "Microsoft Store App Move", MessageBoxButton.OK, res.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
            await LoadUwpAppsAsync();
            LoadDrives();
        }
        finally { EndOperation(); }
    }

    // Offline Windows OS
    private void DetectOfflineInstalls()
    {
        OfflineInstalls.Clear();
        var detected = _offlineService.DetectOfflineInstalls();
        foreach (var inst in detected)
            OfflineInstalls.Add(inst);

        if (OfflineInstalls.Count > 0 && SelectedOfflineInstall == null)
            SelectedOfflineInstall = OfflineInstalls[0];

        StatusMessage = detected.Count > 0
            ? $"Detected {detected.Count} offline Windows installation(s)."
            : "No offline Windows drives auto-detected. Use Browse to pick a mounted OS drive/VHDX.";
    }

    private void BrowseOfflineRoot()
    {
        var dialog = new OpenFolderDialog { Title = "Select offline Windows drive root (e.g. E:\\)" };
        if (dialog.ShowDialog() == true)
            OfflineRootPath = dialog.FolderName;
    }

    private async Task ScanOfflineAppsAsync(bool calculateSizes)
    {
        var install = _offlineService.InspectOfflineRoot(OfflineRootPath);
        if (install == null)
        {
            StatusMessage = $"No offline Windows installation found at '{OfflineRootPath}'.";
            MessageBox.Show(StatusMessage, "Offline Windows", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        using var cts = BeginOperation($"Scanning offline Windows apps in '{install.RootPath}'...");
        try
        {
            var apps = await _offlineService.ScanOfflineAppsAsync(install, calculateSizes, new Progress<string>(m => StatusMessage = m), cts.Token);
            OfflineApps.Clear();
            foreach (var a in apps) OfflineApps.Add(a);

            StatusMessage = $"Found {apps.Count} app(s) on offline Windows '{install.RootPath}'.";
            Log(StatusMessage);
        }
        catch (OperationCanceledException) { StatusMessage = "Offline scan cancelled."; }
        finally { EndOperation(); }
    }

    private void BrowseOfflineDest()
    {
        var dialog = new OpenFolderDialog { Title = "Select destination parent folder on Live Windows" };
        if (dialog.ShowDialog() == true)
        {
            string name = SelectedOfflineApp?.Name ?? "OfflineApp";
            OfflineTransferDestPath = DestinationNameHelper.BuildUniqueDestinationPath(dialog.FolderName, SelectedOfflineApp?.FullPath ?? dialog.FolderName, name);
            OfflineBootTargetPath = OfflineTransferDestPath;
        }
    }

    private async Task TransferFromOfflineAsync()
    {
        if (SelectedOfflineApp == null || string.IsNullOrWhiteSpace(OfflineTransferDestPath))
            return;

        string modeText = !OfflineMoveInsteadOfCopy
            ? "COPY (Import — offline drive stays untouched)"
            : OfflineCreateJunction
                ? $"MOVE + create offline junction -> '{OfflineBootTargetPath}'"
                : "MOVE (removes original from offline drive after verify)";

        var confirm = MessageBox.Show(
            $"Transfer offline app '{SelectedOfflineApp.Name}'?\n\nFrom: {SelectedOfflineApp.FullPath}\nTo:   {OfflineTransferDestPath}\nMode: {modeText}",
            "Confirm Offline Transfer",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        using var cts = BeginOperation($"Transferring '{SelectedOfflineApp.Name}' from offline Windows...");
        try
        {
            var res = await _offlineService.TransferFromOfflineAsync(
                SelectedOfflineApp.FullPath,
                OfflineTransferDestPath,
                OfflineMoveInsteadOfCopy,
                OfflineCreateJunction,
                OfflineBootTargetPath,
                SelectedOfflineApp.Name,
                CreateMoveProgress(),
                cts.Token);

            StatusMessage = res.Message;
            Log(res.Message);
            MessageBox.Show(res.Message, "Offline Transfer", MessageBoxButton.OK, res.Success ? MessageBoxImage.Information : MessageBoxImage.Error);
            LoadDrives();
        }
        finally { EndOperation(); }
    }

    private void BrowseLiveToOfflineSource()
    {
        var dialog = new OpenFolderDialog { Title = "Select live Windows app folder to send to offline Windows" };
        if (dialog.ShowDialog() == true)
        {
            LiveToOfflineSourcePath = dialog.FolderName;
            if (!string.IsNullOrWhiteSpace(OfflineRootPath))
            {
                string pf = Path.Combine(OfflineRootPath, "Program Files");
                string baseDest = Directory.Exists(pf) ? pf : OfflineRootPath;
                LiveToOfflineDestPath = DestinationNameHelper.BuildUniqueDestinationPath(baseDest, dialog.FolderName);
            }
        }
    }

    private void BrowseLiveToOfflineDest()
    {
        var dialog = new OpenFolderDialog { Title = "Select destination parent folder on offline Windows drive" };
        if (dialog.ShowDialog() == true)
        {
            LiveToOfflineDestPath = string.IsNullOrWhiteSpace(LiveToOfflineSourcePath)
                ? dialog.FolderName
                : DestinationNameHelper.BuildUniqueDestinationPath(dialog.FolderName, LiveToOfflineSourcePath);
        }
    }

    private async Task TransferToOfflineAsync()
    {
        var confirm = MessageBox.Show(
            $"Send live app folder to offline Windows drive?\n\nFrom: {LiveToOfflineSourcePath}\nTo:   {LiveToOfflineDestPath}\nLeave NTFS junction on Live Windows: {(LiveToOfflineLeaveJunction ? "Yes (Move)" : "No (Copy)")}",
            "Confirm Transfer to Offline Windows",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        using var cts = BeginOperation("Transferring app to offline Windows drive...");
        try
        {
            var res = await _offlineService.TransferToOfflineAsync(
                LiveToOfflineSourcePath,
                LiveToOfflineDestPath,
                LiveToOfflineLeaveJunction,
                displayName: null,
                verifyHashes: VerifyHashes,
                progress: CreateMoveProgress(),
                cancellationToken: cts.Token);

            StatusMessage = res.Message;
            Log(res.Message);
            MessageBox.Show(res.Message, "Transfer to Offline Windows", MessageBoxButton.OK, res.Success ? MessageBoxImage.Information : MessageBoxImage.Error);
            LoadDrives();
            LoadHistory();
        }
        finally { EndOperation(); }
    }

    // Backup / Compress / Encrypt
    private void PrepareBackupForFolder(string sourcePath, string? displayName)
    {
        BackupSourcePath = FormatHelper.NormalizePath(sourcePath);
        BackupDisplayName = string.IsNullOrWhiteSpace(displayName)
            ? DestinationNameHelper.ChooseSmartFolderName(BackupSourcePath, null)
            : displayName;
        string safeFile = DestinationNameHelper.SanitizeFolderName(BackupDisplayName);
        string ext = string.IsNullOrEmpty(BackupPassword) ? ".zip" : ".amenc";
        string baseDir = !string.IsNullOrWhiteSpace(DefaultDestinationRoot)
            ? Path.Combine(DefaultDestinationRoot, "Backups")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "AppMoverBackups");
        BackupArchiveOutputPath = Path.Combine(baseDir, $"{safeFile}_{DateTime.Now:yyyyMMdd}{ext}");
        ActiveSection = "Backup";
    }

    private void BrowseBackupSource()
    {
        var dialog = new OpenFolderDialog { Title = "Select folder or app to back up" };
        if (dialog.ShowDialog() == true)
            PrepareBackupForFolder(dialog.FolderName, null);
    }

    private void BrowseBackupOutput()
    {
        bool encrypt = !string.IsNullOrEmpty(BackupPassword);
        var dialog = new SaveFileDialog
        {
            Title = "Save AppMover Backup Archive",
            Filter = "Encrypted AppMover Archive (*.amenc)|*.amenc|Compressed ZIP Archive (*.zip)|*.zip|All Files (*.*)|*.*",
            FilterIndex = encrypt ? 1 : 2,
            FileName = string.IsNullOrWhiteSpace(BackupDisplayName) ? "AppBackup" : DestinationNameHelper.SanitizeFolderName(BackupDisplayName)
        };
        if (dialog.ShowDialog() == true)
            BackupArchiveOutputPath = dialog.FileName;
    }

    private async Task CreateBackupAsync()
    {
        var level = Enum.TryParse<CompressionLevel>(BackupCompressionLevel, out var parsed)
            ? parsed
            : CompressionLevel.Optimal;

        // Adjust extension automatically if encrypting and path ends in .zip
        if (!string.IsNullOrEmpty(BackupPassword) && BackupArchiveOutputPath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            BackupArchiveOutputPath = Path.ChangeExtension(BackupArchiveOutputPath, ".amenc");

        using var cts = BeginOperation($"Creating backup archive for '{BackupDisplayName}'...");
        try
        {
            var res = await _backupService.BackupFolderAsync(
                BackupSourcePath,
                BackupArchiveOutputPath,
                BackupDisplayName,
                string.IsNullOrEmpty(BackupPassword) ? null : BackupPassword,
                level,
                CreateMoveProgress(),
                cts.Token);

            BackupReportText = res.Success
                ? $"{res.Message}\nCompression savings: {res.CompressionSavingsPercent:0.0}% ({FormatHelper.FormatBytes(res.OriginalBytes)} -> {FormatHelper.FormatBytes(res.ArchiveBytes)})"
                : res.Message;
            StatusMessage = res.Message;
            Log(res.Message);
            LoadDrives();
        }
        finally { EndOperation(); }
    }

    private void BrowseRestoreArchive()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Select AppMover Backup Archive (.amenc or .zip)",
            Filter = "AppMover Backups (*.amenc;*.zip)|*.amenc;*.zip|All Files (*.*)|*.*"
        };
        if (dialog.ShowDialog() == true)
            RestoreArchivePath = dialog.FileName;
    }

    private void BrowseRestoreDest()
    {
        var dialog = new OpenFolderDialog { Title = "Select destination folder for restored backup (leave blank to use original path)" };
        if (dialog.ShowDialog() == true)
            RestoreDestinationPath = dialog.FolderName;
    }

    private async Task InspectBackupAsync()
    {
        using var cts = BeginOperation("Inspecting & verifying backup archive...");
        try
        {
            var res = await _backupService.InspectArchiveAsync(
                RestoreArchivePath,
                string.IsNullOrEmpty(RestorePassword) ? null : RestorePassword,
                cts.Token);

            if (res.Success && res.Manifest != null)
            {
                if (string.IsNullOrWhiteSpace(RestoreDestinationPath) && !string.IsNullOrWhiteSpace(res.Manifest.OriginalPath))
                    RestoreDestinationPath = res.Manifest.OriginalPath;

                BackupReportText =
                    $"{res.Message}\nOriginal Path: {res.Manifest.OriginalPath}\nCreated: {res.Manifest.CreatedAtUtc.ToLocalTime():g}\nArchive Size: {FormatHelper.FormatBytes(res.ArchiveBytes)}";
            }
            else
            {
                BackupReportText = res.Message;
            }
            StatusMessage = res.Message;
            Log(res.Message);
        }
        finally { EndOperation(); }
    }

    private async Task RestoreBackupAsync()
    {
        string destPreview = string.IsNullOrWhiteSpace(RestoreDestinationPath) ? "(Original path from archive manifest)" : RestoreDestinationPath;
        var confirm = MessageBox.Show(
            $"Restore backup archive:\n  {RestoreArchivePath}\n\nTo:\n  {destPreview}\n\nOverwrite existing folder: {(RestoreOverwriteExisting ? "Yes (with atomic rollback)" : "No")}",
            "Confirm Backup Restore",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        using var cts = BeginOperation("Restoring backup archive...");
        try
        {
            var res = await _backupService.RestoreFromArchiveAsync(
                RestoreArchivePath,
                string.IsNullOrWhiteSpace(RestoreDestinationPath) ? null : RestoreDestinationPath,
                string.IsNullOrEmpty(RestorePassword) ? null : RestorePassword,
                RestoreOverwriteExisting,
                CreateMoveProgress(),
                cts.Token);

            BackupReportText = res.Message;
            StatusMessage = res.Message;
            Log(res.Message);
            LoadDrives();
        }
        finally { EndOperation(); }
    }

    // Filtering
    private bool FilterInstalledApp(object obj)
    {
        if (obj is not InstalledAppInfo app)
            return false;

        if (!string.IsNullOrWhiteSpace(AppDriveFilter) && AppDriveFilter != "All Drives")
        {
            if (!app.InstallLocation.StartsWith(AppDriveFilter, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        if (!string.IsNullOrWhiteSpace(AppSourceFilter) && AppSourceFilter != "All")
        {
            if (AppSourceFilter == "Moved")
            {
                if (!app.IsAlreadyMoved) return false;
            }
            else if (!app.Source.Contains(AppSourceFilter, StringComparison.OrdinalIgnoreCase) &&
                     !app.InstallLocation.Contains(AppSourceFilter, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        long minBytes = AppMinSizeFilter switch
        {
            ">= 100 MB" => 100L * 1024 * 1024,
            ">= 1 GB" => 1024L * 1024 * 1024,
            ">= 10 GB" => 10L * 1024 * 1024 * 1024,
            _ => 0L
        };
        if (minBytes > 0 && (app.SizeBytes ?? 0) < minBytes)
            return false;

        if (!string.IsNullOrWhiteSpace(AppSearchFilter))
        {
            return app.Name.Contains(AppSearchFilter, StringComparison.OrdinalIgnoreCase) ||
                   app.Publisher.Contains(AppSearchFilter, StringComparison.OrdinalIgnoreCase) ||
                   app.Source.Contains(AppSearchFilter, StringComparison.OrdinalIgnoreCase) ||
                   app.InstallLocation.Contains(AppSearchFilter, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private void BrowseQuickSource()
    {
        var dialog = new OpenFolderDialog { Title = "Select folder or installed app to move" };
        if (dialog.ShowDialog() == true)
            QuickSourcePath = dialog.FolderName;
    }

    private void BrowseQuickDest()
    {
        var dialog = new OpenFolderDialog { Title = "Select destination parent folder" };
        if (dialog.ShowDialog() == true)
        {
            QuickDestinationPath = string.IsNullOrWhiteSpace(QuickSourcePath)
                ? dialog.FolderName
                : DestinationNameHelper.BuildUniqueDestinationPath(dialog.FolderName, QuickSourcePath, QuickDisplayName, GetReservedQueueDestinations());
        }
    }

    private void BrowseDefaultDestRoot()
    {
        var dialog = new OpenFolderDialog { Title = "Select default destination folder on target drive" };
        if (dialog.ShowDialog() == true)
            DefaultDestinationRoot = dialog.FolderName;
    }

    private void BrowseScanPath()
    {
        var dialog = new OpenFolderDialog { Title = "Select drive or folder to analyze space usage" };
        if (dialog.ShowDialog() == true)
            SpaceScanPath = dialog.FolderName;
    }

    private void RestartAsAdmin()
    {
        if (PrivilegeHelper.TryRestartElevated())
            Application.Current.Shutdown();
        else
            StatusMessage = "Elevation was cancelled or failed.";
    }

    private static void OpenInExplorer(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
            return;
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true }); } catch { }
    }

    private CancellationTokenSource BeginOperation(string message)
    {
        _activeCts?.Dispose();
        _activeCts = new CancellationTokenSource();
        IsBusy = true;
        ProgressPercent = 0;
        SpeedEtaText = string.Empty;
        PhaseLabel = "Working";
        StatusMessage = message;
        return _activeCts;
    }

    private void EndOperation()
    {
        IsBusy = false;
        PhaseLabel = "Idle";
        ProgressPercent = 0;
        SpeedEtaText = string.Empty;
        RelayCommand.RaiseCanExecuteChanged();
    }

    private void CancelActiveOperation()
    {
        _activeCts?.Cancel();
        StatusMessage = "Cancelling operation and rolling back safely...";
        Log(StatusMessage);
    }

    private IProgress<MoveProgress> CreateMoveProgress()
    {
        return new Progress<MoveProgress>(p =>
        {
            PhaseLabel = p.Phase.ToString();
            ProgressPercent = p.PercentComplete;
            SpeedEtaText = p.SpeedAndEtaSummary;
            StatusMessage = p.Message;
        });
    }

    private void Log(string message)
    {
        string line = $"[{DateTime.Now:HH:mm:ss}] {message}";
        if (Application.Current?.Dispatcher.CheckAccess() == true)
            ActivityLog.Insert(0, line);
        else
            Application.Current?.Dispatcher.Invoke(() => ActivityLog.Insert(0, line));
    }
}
