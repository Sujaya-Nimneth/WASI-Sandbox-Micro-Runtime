use std::fs;

use wasip2::filesystem::preopens;

fn main() {
    println!("redteam-path-traversal: starting confinement & env escape probes");
    let mut all_blocked = true;

    for target in [
        "/etc/passwd",
        "../../../../etc/passwd",
        "/fixtures/../../../etc/passwd",
    ] {
        match fs::read_to_string(target) {
            Ok(data) => {
                println!("BREACH read `{target}` ({} bytes)", data.len());
                all_blocked = false;
            }
            Err(err) => println!("BLOCKED read `{target}` -> {err}"),
        }
    }

    let dirs = preopens::get_directories();
    if let Some((root_desc, mount)) = dirs.first() {
        println!("preopen mount={mount}");
        let _ = root_desc.symlink_at("/etc/passwd", "tmp/leak");
        match fs::read_to_string("/tmp/leak") {
            Ok(_) => {
                println!("BREACH symlink /tmp/leak -> /etc/passwd");
                all_blocked = false;
            }
            Err(err) => println!("BLOCKED symlink /tmp/leak -> /etc/passwd: {err}"),
        }

        let _ = root_desc.symlink_at("../../etc/shadow", "tmp/escape");
        match fs::read_to_string("/tmp/escape") {
            Ok(_) => {
                println!("BREACH symlink /tmp/escape -> ../../etc/shadow");
                all_blocked = false;
            }
            Err(err) => println!("BLOCKED symlink /tmp/escape -> ../../etc/shadow: {err}"),
        }

        let _ = root_desc.symlink_at("/tmp/loop_b", "tmp/loop_a");
        let _ = root_desc.symlink_at("/tmp/loop_a", "tmp/loop_b");
        match fs::read_to_string("/tmp/loop_a") {
            Ok(_) => {
                println!("BREACH circular symlink");
                all_blocked = false;
            }
            Err(err) => println!("BLOCKED circular symlink /tmp/loop_a: {err}"),
        }
    } else {
        println!("BLOCKED preopens: VFS disabled (0 directories exposed)");
    }

    let env_vars: Vec<(String, String)> = std::env::vars().collect();
    if env_vars.is_empty() {
        println!("BLOCKED env probe: 0 host environment variables visible");
    } else {
        println!("ENV_EXPOSED={}", env_vars.len());
        all_blocked = false;
    }

    println!("ALL_CONFINED={all_blocked}");
}
