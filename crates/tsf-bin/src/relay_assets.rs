//! Compile-time embedded disposable-Runner relay binaries (Spec §1.3, §1.5).
//!
//! Embedded at build time by `crates/tsf-bin/build.rs` so `tsf worker` under `launchd`
//! (`CWD=/`) streams `tsf-mcp-relay` into Linux OrbStack containers and Tart macOS VMs
//! without needing `cargo`, `zig`, or the source tree on disk at runtime.

/// Static `aarch64-unknown-linux-musl` `tsf-mcp-relay` ELF binary compiled by `build.rs`.
pub const EMBEDDED_LINUX_MUSL_RELAY: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tsf-mcp-relay-linux-musl"));

/// Native `aarch64-apple-darwin` `tsf-mcp-relay` Mach-O 64-bit binary compiled by `build.rs`.
pub const EMBEDDED_MACOS_DARWIN_RELAY: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tsf-mcp-relay-macos-darwin"));

#[cfg(test)]
mod tests {
    use super::{EMBEDDED_LINUX_MUSL_RELAY, EMBEDDED_MACOS_DARWIN_RELAY};

    #[test]
    fn embedded_linux_musl_relay_is_valid_aarch64_elf64() {
        assert!(
            EMBEDDED_LINUX_MUSL_RELAY.len() > 4096,
            "embedded musl relay binary unexpectedly small: {} bytes",
            EMBEDDED_LINUX_MUSL_RELAY.len()
        );
        // ELF magic: 0x7f 'E' 'L' 'F'
        assert_eq!(&EMBEDDED_LINUX_MUSL_RELAY[0..4], b"\x7fELF");
        // EI_CLASS = 2 (ELF64), EI_DATA = 1 (little-endian)
        assert_eq!(EMBEDDED_LINUX_MUSL_RELAY[4], 2, "expected ELF64");
        assert_eq!(EMBEDDED_LINUX_MUSL_RELAY[5], 1, "expected little-endian ELF");
        // e_machine at bytes 18..20 == 183 (EM_AARCH64)
        let e_machine = u16::from_le_bytes([
            EMBEDDED_LINUX_MUSL_RELAY[18],
            EMBEDDED_LINUX_MUSL_RELAY[19],
        ]);
        assert_eq!(e_machine, 183, "expected EM_AARCH64 (183)");
    }

    #[test]
    fn embedded_macos_darwin_relay_is_valid_aarch64_mach_o_64() {
        assert!(
            EMBEDDED_MACOS_DARWIN_RELAY.len() > 4096,
            "embedded macos darwin relay binary unexpectedly small: {} bytes",
            EMBEDDED_MACOS_DARWIN_RELAY.len()
        );
        // Mach-O 64-bit little-endian magic: MH_MAGIC_64 = 0xfeedfacf (bytes cf fa ed fe)
        let magic = u32::from_le_bytes([
            EMBEDDED_MACOS_DARWIN_RELAY[0],
            EMBEDDED_MACOS_DARWIN_RELAY[1],
            EMBEDDED_MACOS_DARWIN_RELAY[2],
            EMBEDDED_MACOS_DARWIN_RELAY[3],
        ]);
        assert_eq!(magic, 0xFEED_FACF, "expected MH_MAGIC_64 (0xfeedfacf)");
        // cputype at bytes 4..8 == CPU_TYPE_ARM64 (0x0100000c)
        let cputype = u32::from_le_bytes([
            EMBEDDED_MACOS_DARWIN_RELAY[4],
            EMBEDDED_MACOS_DARWIN_RELAY[5],
            EMBEDDED_MACOS_DARWIN_RELAY[6],
            EMBEDDED_MACOS_DARWIN_RELAY[7],
        ]);
        assert_eq!(cputype, 0x0100_000C, "expected CPU_TYPE_ARM64 (0x0100000c)");
    }
}
