fn main() {
    println!("cargo:rerun-if-changed=ui/app.slint");
    println!("cargo:rerun-if-changed=ui/assets/password-maker-icon.ico");
    slint_build::compile("ui/app.slint").expect("failed to compile Slint UI");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = winresource::WindowsResource::new();
        resource
            .set_icon("ui/assets/password-maker-icon.ico")
            .set("FileDescription", "Password Maker")
            .set("ProductName", "Password Maker")
            .set("OriginalFilename", "password-maker.exe");
        resource
            .compile()
            .expect("failed to embed Windows application resources");
    }
}
