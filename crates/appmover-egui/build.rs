fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        let ico = std::path::Path::new("../../assets/AppMover.ico");
        if ico.is_file() {
            res.set_icon(ico.to_str().unwrap());
        }
        res.set("ProductName", "App Mover");
        res.set("FileDescription", "App Mover 2.0 — Safe Windows app & folder relocation");
        let _ = res.compile();
    }
}
