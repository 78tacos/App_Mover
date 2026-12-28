use std::collections::HashMap;
use std::fs;
use std::path::Path;

use appmover_core::backup::BackupCompression;
use appmover_core::format;
use appmover_core::native;
use appmover_core::{
    AppMoveEngine, BackupArchiveService, BatchMoveItem, BatchQueueRunner, CompanionDataFinder,
    DestinationNameHelper, DriveInfoModel, FileSystemScanner, InstalledAppScanner,
    JunctionManagerService, LinkHealthStatus, MoveHistoryStore, MoveRecord, MoveRecordStatus,
    OfflineWindowsService, SafetyValidator,
};
use tempfile::TempDir;

#[test]
fn junction_create_read_access_and_safe_delete() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("target_data");
    let link = tmp.path().join("link_point");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("hello.txt"), "world-123").unwrap();

    native::junction::create(&link, &target).unwrap();
    assert!(native::junction::is_junction(&link));
    assert!(!native::junction::is_junction(&target));
    assert!(format::paths_equal(
        native::junction::get_target(&link).as_deref().unwrap(),
        &target.to_string_lossy()
    ));

    assert_eq!(fs::read_to_string(link.join("hello.txt")).unwrap(), "world-123");
    fs::write(link.join("via_link.txt"), "written-through-link").unwrap();
    assert!(target.join("via_link.txt").is_file());

    native::junction::delete(&link).unwrap();
    assert!(link.symlink_metadata().is_err());
    assert!(target.join("hello.txt").is_file());
}

#[test]
fn safety_validator_blocks_protected_nesting_nonempty_and_junctions() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("MyApp");
    let non_empty = tmp.path().join("ExistingDest");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&non_empty).unwrap();
    fs::write(src.join("app.exe"), "binary").unwrap();
    fs::write(non_empty.join("blocker.txt"), "occupied").unwrap();

    assert!(SafetyValidator::is_protected_system_path("C:\\").is_err());
    assert!(SafetyValidator::is_protected_system_path("/").is_err());

    let v = SafetyValidator::new(None);
    let nested = v.validate_move(
        &src.to_string_lossy(),
        &src.join("SubDest").to_string_lossy(),
        None,
    );
    assert!(!nested.is_safe());
    assert!(nested.errors.iter().any(|e| e.contains("inside the source")));

    let ne = v.validate_move(&src.to_string_lossy(), &non_empty.to_string_lossy(), None);
    assert!(!ne.is_safe());
    assert!(ne.errors.iter().any(|e| e.contains("not empty")));

    let valid = v.validate_move(
        &src.to_string_lossy(),
        &tmp.path().join("MovedMyApp").to_string_lossy(),
        None,
    );
    assert!(valid.is_safe(), "errors: {:?}", valid.errors);
    assert_eq!(valid.estimated_file_count, 1);

    let jlink = tmp.path().join("AlreadyJunction");
    native::junction::create(&jlink, &src).unwrap();
    let jcheck = v.validate_move(
        &jlink.to_string_lossy(),
        &tmp.path().join("SomewhereElse").to_string_lossy(),
        None,
    );
    assert!(!jcheck.is_safe());
    assert!(jcheck.errors.iter().any(|e| e.contains("already an NTFS junction")));
    native::junction::delete(&jlink).unwrap();
}

#[test]
fn dry_run_validates_without_mutating() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("SampleApp");
    let dst = tmp.path().join("SampleApp_Moved");
    let hist_path = tmp.path().join("history.json");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("data.bin"), "payload").unwrap();

    let history = MoveHistoryStore::new(Some(&hist_path));
    let engine = AppMoveEngine::new(Some(history.clone()), None);
    let res = engine.move_folder(
        &src.to_string_lossy(),
        &dst.to_string_lossy(),
        Some("SampleApp"),
        true,
        false,
        None,
        None,
    );
    assert!(res.success && res.dry_run, "{}", res.message);
    assert!(!dst.exists());
    assert!(!native::junction::is_junction(&src));
    assert!(history.get_all().is_empty());
}

#[test]
fn full_move_with_sha256_nested_junction_and_restore() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("SourceApp");
    let dst = tmp.path().join("DestDrive").join("SourceApp");
    let nested_target = tmp.path().join("ExternalSharedAssets");
    let hist_path = tmp.path().join("history.json");

    fs::create_dir_all(src.join("bin/plugins")).unwrap();
    fs::create_dir_all(&nested_target).unwrap();
    fs::write(nested_target.join("shared.dat"), "shared-content").unwrap();
    fs::write(src.join("app.config"), "setting=true").unwrap();
    let ro_file = src.join("bin/readonly.dll");
    fs::write(&ro_file, "A".repeat(4096)).unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();
    fs::write(src.join("bin/plugins/plugin.bin"), [1u8, 2, 3, 4, 5, 6, 7, 8]).unwrap();

    native::junction::create(&src.join("assets_link"), &nested_target).unwrap();

    let history = MoveHistoryStore::new(Some(&hist_path));
    let engine = AppMoveEngine::new(Some(history.clone()), None);

    let mv = engine.move_folder(
        &src.to_string_lossy(),
        &dst.to_string_lossy(),
        Some("Test App"),
        false,
        true,
        None,
        None,
    );
    assert!(mv.success, "move failed: {}", mv.message);
    let rec = mv.record.unwrap();
    assert!(native::junction::is_junction(&src));
    assert_eq!(fs::read_to_string(src.join("app.config")).unwrap(), "setting=true");
    assert_eq!(fs::read_to_string(src.join("bin/readonly.dll")).unwrap().len(), 4096);
    assert!(native::junction::is_junction(&dst.join("assets_link")));
    assert_eq!(
        fs::read_to_string(src.join("assets_link/shared.dat")).unwrap(),
        "shared-content"
    );

    let health = history.get_all_with_health();
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].health, LinkHealthStatus::Healthy);

    let restored = engine.restore_record(&rec, false, true, None, None);
    assert!(restored.success, "restore failed: {}", restored.message);
    assert!(src.is_dir() && !native::junction::is_junction(&src));
    assert!(!dst.exists());
    assert_eq!(fs::read_to_string(src.join("app.config")).unwrap(), "setting=true");
    assert!(src.join("bin/plugins/plugin.bin").is_file());

    let after = history.get_all_with_health();
    assert_eq!(after[0].health, LinkHealthStatus::Restored);
    assert_eq!(after[0].record.status, MoveRecordStatus::Restored);
}

#[test]
fn rollback_on_mid_swap_failure() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("CriticalApp");
    let dst = tmp.path().join("DestCriticalApp");
    let hist_path = tmp.path().join("history.json");

    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("important.txt"), "do-not-lose-me").unwrap();

    let history = MoveHistoryStore::new(Some(&hist_path));
    let mut engine = AppMoveEngine::new(Some(history.clone()), None);
    engine.on_after_backup_rename = Some(Box::new(|| {
        Err("Simulated crash right before junction creation!".to_string())
    }));

    let res = engine.move_folder(
        &src.to_string_lossy(),
        &dst.to_string_lossy(),
        Some("CriticalApp"),
        false,
        false,
        None,
        None,
    );
    assert!(!res.success);
    assert!(src.is_dir() && !native::junction::is_junction(&src));
    assert_eq!(
        fs::read_to_string(src.join("important.txt")).unwrap(),
        "do-not-lose-me"
    );
    assert!(!dst.exists());
    assert!(history.get_all().is_empty());
}

#[test]
fn scanner_cycle_safety_and_ranking() {
    let tmp = TempDir::new().unwrap();
    let big = tmp.path().join("BigFolder");
    let small = tmp.path().join("SmallFolder");
    fs::create_dir_all(&big).unwrap();
    fs::create_dir_all(&small).unwrap();
    fs::write(big.join("big.bin"), vec![0u8; 100_000]).unwrap();
    fs::write(small.join("small.bin"), vec![0u8; 1_000]).unwrap();
    native::junction::create(&big.join("LoopToParent"), tmp.path()).unwrap();

    let scanner = FileSystemScanner::new();
    let entries = scanner.scan_subfolders(&tmp.path().to_string_lossy(), 10, None, None);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "BigFolder");
    assert_eq!(entries[0].size_bytes, 100_000);
    assert_eq!(entries[1].name, "SmallFolder");
    assert_eq!(entries[1].size_bytes, 1_000);
}

#[test]
fn batch_queue_continue_on_error() {
    let tmp = TempDir::new().unwrap();
    let a = tmp.path().join("AppA");
    let b = tmp.path().join("AppB");
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    fs::write(a.join("a.txt"), "AAA").unwrap();
    fs::write(b.join("b.txt"), "BBB").unwrap();

    let history = MoveHistoryStore::new(Some(&tmp.path().join("history.json")));
    let engine = AppMoveEngine::new(Some(history.clone()), None);
    let runner = BatchQueueRunner::new(&engine);

    let mut items = vec![
        BatchMoveItem::new(
            "AppA",
            a.to_string_lossy(),
            tmp.path().join("Moved/AppA").to_string_lossy(),
            None,
        ),
        BatchMoveItem::new(
            "Missing",
            tmp.path().join("DoesNotExist").to_string_lossy(),
            tmp.path().join("Moved/Missing").to_string_lossy(),
            None,
        ),
        BatchMoveItem::new(
            "AppB",
            b.to_string_lossy(),
            tmp.path().join("Moved/AppB").to_string_lossy(),
            None,
        ),
    ];

    let summary = runner.run(&mut items, false, false, true, None, None, None);
    assert_eq!(summary.succeeded, 2);
    assert_eq!(summary.failed, 1);
    assert!(native::junction::is_junction(&a));
    assert!(native::junction::is_junction(&b));
    assert_eq!(history.get_all().len(), 2);
}

#[test]
fn history_persistence_and_health_detection() {
    let tmp = TempDir::new().unwrap();
    let orig = tmp.path().join("Orig");
    let dest = tmp.path().join("Dest");
    fs::create_dir_all(&dest).unwrap();
    native::junction::create(&orig, &dest).unwrap();

    let store = MoveHistoryStore::new(Some(&tmp.path().join("history.json")));
    let rec = MoveRecord::new(
        "HealthTest",
        orig.to_string_lossy(),
        dest.to_string_lossy(),
        1234,
        1,
    );
    store.add_or_update(&rec).unwrap();
    assert_eq!(store.get_all_with_health()[0].health, LinkHealthStatus::Healthy);

    fs::remove_dir(&dest).unwrap();
    assert_eq!(
        store.get_all_with_health()[0].health,
        LinkHealthStatus::DestinationMissing
    );
}

#[test]
fn app_scanner_appdata_steam_epic_and_games() {
    let tmp = TempDir::new().unwrap();
    let local = tmp.path().join("Local");
    let roaming = tmp.path().join("Roaming");

    let prog_app = local.join("Programs/CoolEditor");
    let nested = local.join("Programs/VendorSuite/SubTool");
    let direct = local.join("ChatClient");
    let config_only = local.join("PureConfigFolder");
    let temp_dir = local.join("Temp");
    let roam_app = roaming.join("PortableTool");
    let uninst_only = roaming.join("OnlyUninstaller");

    for d in [
        &prog_app,
        &nested,
        &direct.join("app-1.0"),
        &config_only,
        &temp_dir,
        &roam_app,
        &uninst_only,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(prog_app.join("CoolEditor.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(nested.join("SubTool.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(direct.join("app-1.0/ChatClient.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(config_only.join("settings.json"), "{}").unwrap();
    fs::write(temp_dir.join("SomeTemp.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(roam_app.join("PortableTool.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(uninst_only.join("uninstall.exe"), [0x4D, 0x5A]).unwrap();

    let mut found = HashMap::new();
    InstalledAppScanner::scan_appdata_locations(
        Some(&local.to_string_lossy()),
        Some(&roaming.to_string_lossy()),
        &mut found,
        None,
    );
    assert_eq!(found.len(), 4, "found: {:?}", found.keys().collect::<Vec<_>>());

    // Steam & Epic
    let steam_lib = tmp.path().join("SteamLib");
    let steam_apps = steam_lib.join("steamapps");
    let steam_game = steam_apps.join("common/SpaceQuest");
    fs::create_dir_all(&steam_game).unwrap();
    fs::write(steam_game.join("SpaceQuest.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(
        steam_apps.join("appmanifest_12345.acf"),
        r#""AppState" { "appid" "12345" "name" "Space Quest Remastered" "installdir" "SpaceQuest" "SizeOnDisk" "9876543210" }"#,
    )
    .unwrap();

    let epic_manifests = tmp.path().join("EpicManifests");
    let epic_game = tmp.path().join("EpicGames/CyberRunner");
    fs::create_dir_all(&epic_manifests).unwrap();
    fs::create_dir_all(&epic_game).unwrap();
    let epic_json = serde_json::json!({
        "DisplayName": "Cyber Runner",
        "InstallLocation": epic_game.to_string_lossy(),
        "InstallSize": 4567890123u64,
        "AppVersionString": "2.1.0"
    });
    fs::write(epic_manifests.join("cyber.item"), epic_json.to_string()).unwrap();

    let mut game_found = HashMap::new();
    InstalledAppScanner::scan_steam_library_path(&steam_lib, &mut game_found, None);
    InstalledAppScanner::scan_epic_manifests_dir(&epic_manifests, &mut game_found, None);
    assert_eq!(game_found.len(), 2);
}

#[test]
fn destination_naming_and_collision_avoidance() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("Teamfight Tactics")).unwrap();
    fs::write(tmp.path().join("Teamfight Tactics/occupied.txt"), "x").unwrap();

    let p1 = DestinationNameHelper::build_unique_destination_path(
        &tmp.path().to_string_lossy(),
        r"C:\Games\Riot Games\Teamfight Tactics\Live",
        Some("Teamfight Tactics"),
        &[],
    );
    assert_eq!(Path::new(&p1).file_name().unwrap(), "Teamfight Tactics_2");

    let p2 = DestinationNameHelper::build_unique_destination_path(
        &tmp.path().to_string_lossy(),
        r"C:\Games\Riot Games\Teamfight Tactics\Live",
        Some("Teamfight Tactics"),
        &[p1],
    );
    assert_eq!(Path::new(&p2).file_name().unwrap(), "Teamfight Tactics_3");

    let p3 = DestinationNameHelper::choose_smart_folder_name(r"C:\Apps\MyTool\bin", None);
    assert_eq!(p3, "MyTool_bin");
}

#[test]
fn companion_data_finder_discovers_known_and_token_matches() {
    let tmp = TempDir::new().unwrap();
    let user = tmp.path().join("User");
    let local = user.join("AppData/Local");
    let roaming = user.join("AppData/Roaming");
    let progdata = tmp.path().join("ProgramData");
    let install = local.join("Programs/Ollama");
    let models = user.join(".ollama");
    let roam_ollama = roaming.join("Ollama");

    for d in [&install, &models, &roam_ollama] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(models.join("model.gguf"), vec![0u8; 8192]).unwrap();
    fs::write(roam_ollama.join("config.json"), "{}").unwrap();

    let finder = CompanionDataFinder::new(None);
    let results = finder.find_companions(
        "Ollama version 0.40",
        Some("Ollama"),
        &install.to_string_lossy(),
        None,
        Some(&user.to_string_lossy()),
        Some(&local.to_string_lossy()),
        Some(&roaming.to_string_lossy()),
        Some(&progdata.to_string_lossy()),
    );
    assert!(results.iter().any(|c| c.size_bytes == 8192 && c.name == ".ollama"));
    assert!(results.iter().any(|c| c.name == "Ollama"));
    assert!(!results.iter().any(|c| format::paths_equal(&c.full_path, &install.to_string_lossy())));
}

#[test]
fn junction_manager_scan_broken_and_relink() {
    let tmp = TempDir::new().unwrap();
    let target_a = tmp.path().join("TargetA");
    let target_b = tmp.path().join("TargetB");
    let link = tmp.path().join("Links/AppLink");
    fs::create_dir_all(&target_a).unwrap();
    fs::create_dir_all(&target_b).unwrap();
    fs::write(target_b.join("marker.txt"), "relinked-ok").unwrap();
    native::junction::create(&link, &target_a).unwrap();
    fs::remove_dir(&target_a).unwrap();

    let svc = JunctionManagerService::new(Some(MoveHistoryStore::new(Some(
        &tmp.path().join("hist.json"),
    ))));
    let scanned = svc.scan_junctions(&tmp.path().to_string_lossy(), 3, None, None);
    assert_eq!(scanned.len(), 1);
    assert!(!scanned[0].is_target_valid);

    let res = svc.relink_junction(&link.to_string_lossy(), &target_b.to_string_lossy());
    assert!(res.success, "{}", res.message);
    assert_eq!(fs::read_to_string(link.join("marker.txt")).unwrap(), "relinked-ok");

    let rescanned = svc.scan_junctions(&tmp.path().to_string_lossy(), 3, None, None);
    assert_eq!(rescanned.len(), 1);
    assert!(rescanned[0].is_target_valid);
}

#[test]
fn backup_zip_and_aes256_gcm_amenc_roundtrip_and_tamper_check() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("AppToBackup");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("config.ini"), "Z".repeat(16384)).unwrap();
    fs::write(src.join("sub/data.bin"), [10u8, 20, 30, 40, 50]).unwrap();

    let svc = BackupArchiveService::new();

    // Standard ZIP
    let zip_path = tmp.path().join("out/app.zip");
    let zres = svc.backup_folder(
        &src.to_string_lossy(),
        &zip_path.to_string_lossy(),
        Some("MyBackupApp"),
        None,
        BackupCompression::Optimal,
        None,
        None,
    );
    assert!(zres.success, "{}", zres.message);
    assert!(zres.archive_bytes < zres.original_bytes);

    let z_restore_dir = tmp.path().join("RestoredZip");
    let zrest = svc.restore_from_archive(
        &zip_path.to_string_lossy(),
        Some(&z_restore_dir.to_string_lossy()),
        None,
        false,
        None,
        None,
    );
    assert!(zrest.success, "{}", zrest.message);
    assert_eq!(fs::read_to_string(z_restore_dir.join("config.ini")).unwrap().len(), 16384);

    // Encrypted .amenc
    let enc_path = tmp.path().join("out/app.amenc");
    let eres = svc.backup_folder(
        &src.to_string_lossy(),
        &enc_path.to_string_lossy(),
        Some("SecretApp"),
        Some("CorrectHorseBatteryStaple!"),
        BackupCompression::Optimal,
        None,
        None,
    );
    assert!(eres.success, "{}", eres.message);
    assert!(BackupArchiveService::is_encrypted_archive(&enc_path));

    let wrong = svc.inspect_archive(&enc_path.to_string_lossy(), Some("WrongPw"), None);
    assert!(!wrong.success);

    let ok = svc.inspect_archive(
        &enc_path.to_string_lossy(),
        Some("CorrectHorseBatteryStaple!"),
        None,
    );
    assert!(ok.success, "{}", ok.message);
    assert_eq!(ok.manifest.unwrap().file_count, 2);

    let enc_restore = tmp.path().join("RestoredEnc");
    let erest = svc.restore_from_archive(
        &enc_path.to_string_lossy(),
        Some(&enc_restore.to_string_lossy()),
        Some("CorrectHorseBatteryStaple!"),
        false,
        None,
        None,
    );
    assert!(erest.success, "{}", erest.message);
    assert_eq!(
        fs::read(enc_restore.join("sub/data.bin")).unwrap(),
        vec![10u8, 20, 30, 40, 50]
    );

    // Tamper last byte -> GCM tag check must reject
    let tampered = tmp.path().join("out/tampered.amenc");
    let mut raw = fs::read(&enc_path).unwrap();
    *raw.last_mut().unwrap() ^= 0xFF;
    fs::write(&tampered, raw).unwrap();
    assert!(!svc
        .inspect_archive(
            &tampered.to_string_lossy(),
            Some("CorrectHorseBatteryStaple!"),
            None,
        )
        .success);
}

#[test]
fn offline_windows_inspect_scan_and_transfer() {
    let tmp = TempDir::new().unwrap();
    let fake_os = tmp.path().join("OfflineOS");
    fs::create_dir_all(fake_os.join("Windows")).unwrap();
    fs::write(fake_os.join("Windows/explorer.exe"), [0x4D, 0x5A]).unwrap();

    let pf_app = fake_os.join("Program Files/LegacyCAD");
    fs::create_dir_all(&pf_app).unwrap();
    fs::write(pf_app.join("LegacyCAD.exe"), [0x4D, 0x5A]).unwrap();
    fs::write(pf_app.join("license.txt"), "cad-ok").unwrap();

    let user_app = fake_os.join("Users/Alex/AppData/Local/Programs/NotePadPro");
    fs::create_dir_all(&user_app).unwrap();
    fs::write(user_app.join("NotePadPro.exe"), [0x4D, 0x5A]).unwrap();

    let svc = OfflineWindowsService::new(
        Some(AppMoveEngine::new(
            Some(MoveHistoryStore::new(Some(&tmp.path().join("hist.json")))),
            None,
        )),
        None,
    );
    let inst = svc.inspect_offline_root(&fake_os.to_string_lossy()).unwrap();
    assert!(inst.user_profiles.contains(&"Alex".to_string()));

    let apps = svc.scan_offline_apps(&inst, true, None, None);
    assert!(apps.iter().any(|a| a.name == "LegacyCAD"));
    assert!(apps.iter().any(|a| a.name == "NotePadPro" && a.user_profile_name == "Alex"));

    let live_dest = tmp.path().join("LiveMoved/LegacyCAD");
    let from_res = svc.transfer_from_offline(
        &pf_app.to_string_lossy(),
        &live_dest.to_string_lossy(),
        true,
        true,
        Some(&live_dest.to_string_lossy()),
        Some("LegacyCAD"),
        None,
        None,
    );
    assert!(from_res.success, "{}", from_res.message);
    assert!(native::junction::is_junction(&pf_app));
    assert_eq!(fs::read_to_string(live_dest.join("license.txt")).unwrap(), "cad-ok");

    let live_src = tmp.path().join("LiveApp");
    fs::create_dir_all(&live_src).unwrap();
    fs::write(live_src.join("tool.cfg"), "exported-to-offline").unwrap();
    let offline_dest = fake_os.join("Program Files/LiveApp");
    let to_res = svc.transfer_to_offline(
        &live_src.to_string_lossy(),
        &offline_dest.to_string_lossy(),
        false,
        None,
        false,
        None,
        None,
    );
    assert!(to_res.success, "{}", to_res.message);
    assert_eq!(
        fs::read_to_string(offline_dest.join("tool.cfg")).unwrap(),
        "exported-to-offline"
    );
}

#[test]
fn space_projections_calculate_deltas() {
    let drives = vec![
        DriveInfoModel {
            name: "C:\\".to_string(),
            volume_label: "OS".to_string(),
            drive_format: "NTFS".to_string(),
            total_bytes: 1000,
            free_bytes: 200,
            is_ready: true,
        },
        DriveInfoModel {
            name: "D:\\".to_string(),
            volume_label: "Data".to_string(),
            drive_format: "NTFS".to_string(),
            total_bytes: 2000,
            free_bytes: 800,
            is_ready: true,
        },
    ];
    let queue = vec![
        BatchMoveItem::new("A", r"C:\Apps\A", r"D:\Moved\A", Some(150)),
        BatchMoveItem::new("B", r"C:\Apps\B", r"D:\Moved\B", Some(50)),
    ];
    let proj = AppMoveEngine::calculate_space_projections(&queue, &drives);
    let c = proj.iter().find(|p| p.drive_name == "C:\\").unwrap();
    let d = proj.iter().find(|p| p.drive_name == "D:\\").unwrap();
    assert_eq!(c.delta_bytes, 200);
    assert_eq!(c.projected_free_bytes(), 400);
    assert_eq!(d.delta_bytes, -200);
    assert_eq!(d.projected_free_bytes(), 600);
}
