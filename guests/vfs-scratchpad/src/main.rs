use std::fs;
use std::io::Write;

fn main() {
    println!("vfs-scratchpad: inspecting /fixtures");

    match fs::read_to_string("/fixtures/welcome.txt") {
        Ok(text) => println!("read /fixtures/welcome.txt ({} bytes)", text.len()),
        Err(err) => println!("read /fixtures/welcome.txt failed: {err}"),
    }

    let report = r#"{"status":"ok","layer":"ephemeral_cow","isolated":true}"#;
    fs::write("/work/report.json", report).expect("create /work/report.json");
    println!("created /work/report.json ({} bytes)", report.len());

    let mut notes = fs::OpenOptions::new()
        .append(true)
        .open("/fixtures/notes.md")
        .expect("open /fixtures/notes.md for append");
    writeln!(notes, "- Appended CoW line from vfs-scratchpad guest").expect("append notes.md");
    println!("modified /fixtures/notes.md");

    fs::remove_file("/fixtures/temp.log").expect("delete /fixtures/temp.log");
    println!("deleted /fixtures/temp.log");
}
