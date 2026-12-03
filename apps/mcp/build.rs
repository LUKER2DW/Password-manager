//! Puts the program's version information into the Windows executable
//! (`../windows-version-info.rs`: product, company, version), as in every program the project
//! releases.

include!("../windows-version-info.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    windows_version_info(
        "Vault MCP server for AI agents",
        "vault-mcp.exe",
        "GPL-3.0-or-later",
        "",
    );
}
