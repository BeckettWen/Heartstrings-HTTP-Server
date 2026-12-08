//! Example: client CONFIG ROUTE URL [CA_FILE] < request-body > response-body
use std::io::{Cursor, Read, Write};
use std::process::{Command, Stdio};

use heartstrings_post_quantum::{MAX_MESSAGE_LENGTH, decrypt_response, encrypt_request};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if !(4..=5).contains(&args.len()) {
        return Err(
            "usage: client CONFIG ROUTE URL [CA_FILE] < request-body > response-body".into(),
        );
    }
    let config = std::fs::read(&args[1])?;
    let mut body = Vec::new();
    std::io::stdin()
        .take((MAX_MESSAGE_LENGTH + 1) as u64)
        .read_to_end(&mut body)?;
    if body.len() > MAX_MESSAGE_LENGTH - 4096 {
        return Err("request too large".into());
    }
    let mut message = bhttp::Message::request(
        b"POST".to_vec(),
        b"https".to_vec(),
        b"localhost".to_vec(),
        args[2].as_bytes().to_vec(),
    );
    message.write_content(&body);
    let mut encoded = Vec::new();
    message.write_bhttp(bhttp::Mode::KnownLength, &mut encoded)?;
    let (encrypted, context) = encrypt_request(&config, &encoded).map_err(|e| format!("{e:?}"))?;

    let mut command = Command::new("curl");
    command.args([
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "30",
        "--proto",
        "=http,https",
        "--header",
        "Content-Type: message/ohttp-req",
        "--data-binary",
        "@-",
        "--",
    ]);
    if args.len() == 5 {
        // Insert certificate option before the URL, not after the `--` delimiter.
        command = Command::new("curl");
        command.args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "30",
            "--proto",
            "=http,https",
            "--cacert",
            &args[4],
            "--header",
            "Content-Type: message/ohttp-req",
            "--data-binary",
            "@-",
            "--",
        ]);
    }
    let mut child = command
        .arg(&args[3])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing curl stdin")?;
    let writer = std::thread::spawn(move || input.write_all(&encrypted));
    let mut response = Vec::new();
    child
        .stdout
        .take()
        .ok_or("missing curl stdout")?
        .take((MAX_MESSAGE_LENGTH + 33) as u64)
        .read_to_end(&mut response)?;
    if response.len() > MAX_MESSAGE_LENGTH + 32 {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        return Err("response too large".into());
    }
    let status = child.wait()?;
    writer.join().map_err(|_| "curl input thread failed")??;
    if !status.success() {
        return Err("HTTP request failed".into());
    }
    let plaintext = decrypt_response(context, &response).map_err(|e| format!("{e:?}"))?;
    let mut cursor = Cursor::new(&plaintext);
    let response = bhttp::Message::read_bhttp(&mut cursor)?;
    if response.control().status().map(|s| s.code()) != Some(200)
        || plaintext[cursor.position() as usize..]
            .iter()
            .any(|b| *b != 0)
    {
        return Err("encrypted request was rejected".into());
    }
    std::io::stdout().write_all(response.content())?;
    Ok(())
}
