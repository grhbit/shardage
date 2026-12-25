use std::process::Command;

#[test]
fn help_and_private_terminal_requirement() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_shardage"))
            .args(args)
            .output()
            .unwrap()
    };
    let help = run(&["--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for cmd in ["seal", "reseal", "open", "verify", "derive"] {
        assert!(help.contains(&format!("shardage {cmd}")));
        let result = run(&[cmd, "unused.age"]);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("interactive terminal")
        );
    }
    assert!(!run(&["split", "1", "2/3"]).status.success());
}
