use std::process::Command;

fn main() {
    println!(
        "cargo:rustc-env=GIT_VERSION={}",
        String::from_utf8(
            Command::new("git")
                .args(["describe", "--tags", "--always", "--dirty"])
                .output()
                .unwrap()
                .stdout
        )
        .unwrap()
    );

    println!(
        "cargo:rustc-env=PROFILE={}",
        std::env::var("PROFILE").unwrap()
    );

    println!("cargo:rustc-rerun-if-changed=.git/HEAD");
}
