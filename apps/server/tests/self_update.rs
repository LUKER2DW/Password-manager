//! The server's own update put in place: a program that says the release's version takes the
//! running one's place, the old one kept beside it; any other is refused and nothing moves.

use vault_server::updates::swap_in;

#[test]
fn a_checked_program_takes_the_old_ones_place() {
    let dir = tempfile::tempdir().unwrap();
    let name = if cfg!(windows) {
        "vault-server.exe"
    } else {
        "vault-server"
    };
    let exe = dir.path().join(name);
    let other = dir.path().join(if cfg!(windows) {
        "vault-server.new.exe"
    } else {
        "vault-server.new"
    });
    std::fs::write(&exe, b"the old program").unwrap();
    std::fs::write(&other, b"unrelated file").unwrap();
    let program = std::fs::read(env!("CARGO_BIN_EXE_vault-server")).unwrap();

    // It says another version: refused, the old program left where it was.
    assert!(swap_in(&exe, &program, "99.0.0").is_err());
    assert_eq!(std::fs::read(&exe).unwrap(), b"the old program");

    swap_in(&exe, &program, env!("CARGO_PKG_VERSION")).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), program);
    let old = dir.path().join(if cfg!(windows) {
        "vault-server.old.exe"
    } else {
        "vault-server.old"
    });
    assert_eq!(std::fs::read(old).unwrap(), b"the old program");
    assert_eq!(std::fs::read(other).unwrap(), b"unrelated file");
}
