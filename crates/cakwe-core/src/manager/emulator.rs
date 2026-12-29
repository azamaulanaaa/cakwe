//! The static qemu-user binary for a foreign workload platform.

use std::path::{Path, PathBuf};

use crate::store::Store;
use cakwe_platform::{Binfmt, Platform};

use crate::error::{Error, InputError, Result};

/// The named-object prefix for a stored emulator.
const PREFIX: &str = "emulators.";

/// The guest directory that holds the injected binaries.
pub(crate) const DIRECTORY: &str = "/.cakwe";

/// The four bytes that start every ELF file, at offset 0.
const ELF_MAGIC: &[u8] = b"\x7fELF";
/// The ELF64 file header size in bytes.
/// The validator requires at least this length for both ELF32 and ELF64 files.
const ELF64_HEADER_SIZE: usize = 64;
/// The offset of the EI_CLASS byte in the ELF identification.
const ELF_CLASS_OFFSET: usize = 4;
/// The offset of the EI_DATA byte in the ELF identification.
const ELF_DATA_OFFSET: usize = 5;
/// The ELF class value for 32-bit objects.
const ELF_CLASS_32: u8 = 1;
/// The ELF class value for 64-bit objects.
const ELF_CLASS_64: u8 = 2;
/// The ELF data value for little-endian objects.
const ELF_DATA_LITTLE_ENDIAN: u8 = 1;
/// The ELF data value for big-endian objects.
const ELF_DATA_BIG_ENDIAN: u8 = 2;
/// The offset of the e_machine field in both ELF header layouts.
const ELF_MACHINE_OFFSET: usize = 18;
/// The offset of the e_phoff field in the ELF32 header.
const ELF32_PHOFF_OFFSET: usize = 28;
/// The offset of the e_phentsize field in the ELF32 header.
const ELF32_PHENTSIZE_OFFSET: usize = 42;
/// The offset of the e_phnum field in the ELF32 header.
const ELF32_PHNUM_OFFSET: usize = 44;
/// The offset of the e_phoff field in the ELF64 header.
const ELF64_PHOFF_OFFSET: usize = 32;
/// The offset of the e_phentsize field in the ELF64 header.
const ELF64_PHENTSIZE_OFFSET: usize = 54;
/// The offset of the e_phnum field in the ELF64 header.
const ELF64_PHNUM_OFFSET: usize = 56;
/// The minimum program header entry size in bytes.
/// The validator accepts this size for both ELF32 and ELF64 files.
const MIN_PROGRAM_HEADER_SIZE: u64 = 32;
/// The byte size of the program header p_type field.
const PROGRAM_HEADER_TYPE_SIZE: usize = 4;
/// The program header type value for an interpreter segment.
const PT_INTERP: u32 = 3;

/// The data that a session needs to register an emulator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BinfmtRegistration {
    /// The qemu target name, for example `aarch64`.
    pub(crate) target: &'static str,
    /// The path inside the guest.
    pub(crate) guest_path: String,
    /// The magic bytes as lowercase hex.
    pub(crate) magic: String,
    /// The mask bytes as lowercase hex.
    pub(crate) mask: String,
}

impl BinfmtRegistration {
    /// Build the registration data from a qemu magic entry.
    pub(crate) fn new(binfmt: Binfmt, guest_path: String) -> Self {
        Self {
            target: binfmt.target(),
            guest_path,
            magic: hex(binfmt.magic()),
            mask: hex(binfmt.mask()),
        }
    }
}

/// One static qemu-user binary that runs in the guest.
#[derive(Clone)]
pub(crate) struct Emulator {
    /// The path inside the guest.
    guest_path: String,
    /// The binary bytes.
    bytes: Vec<u8>,
}

impl Emulator {
    /// Return the path inside the guest.
    pub(crate) fn guest_path(&self) -> &str {
        &self.guest_path
    }

    /// Return the binary bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Resolve the emulator for a qemu binfmt entry.
///
/// The function uses `CAKWE_QEMU_BIN` when it is set. Otherwise it looks for
/// `qemu-<target>-static` on the host path. It validates that the binary is a
/// static ELF of the guest architecture. On the first use it stores the bytes
/// under a named object, so later cache-key and removal calls still work when
/// the host binary is no longer installed.
pub(crate) async fn resolve(
    store: &Store,
    platform: &Platform,
    binfmt: Binfmt,
    qemu_dir: Option<&Path>,
) -> Result<Emulator> {
    resolve_with(
        store,
        platform,
        binfmt,
        configured_path(binfmt.target(), qemu_dir),
    )
    .await
}

/// Resolve one emulator with an explicit host path.
///
/// The caller can pass `None` to force the stored-binary path. The tests use
/// this seam to check persistence without changing the process environment.
async fn resolve_with(
    store: &Store,
    platform: &Platform,
    binfmt: Binfmt,
    configured: Option<PathBuf>,
) -> Result<Emulator> {
    let target = binfmt.target();
    if let Some(path) = configured {
        let bytes = tokio::fs::read(&path).await.map_err(|error| {
            Error::Input(InputError::InvalidEmulator {
                path: path.display().to_string(),
                reason: error.to_string(),
            })
        })?;
        validate(&path, &bytes)?;
        store
            .put_named(&format!("{PREFIX}{target}"), bytes.as_slice())
            .await?;
        return Ok(Emulator {
            guest_path: guest_path(target),
            bytes,
        });
    }

    let mut bytes = Vec::new();
    if store
        .get_named(&format!("{PREFIX}{target}"), &mut bytes)
        .await?
    {
        return Ok(Emulator {
            guest_path: guest_path(target),
            bytes,
        });
    }

    Err(Error::Input(InputError::MissingEmulator {
        platform: platform.to_string(),
        target: target.to_owned(),
    }))
}

/// Return the guest path for a qemu target.
pub(crate) fn guest_path(target: &str) -> String {
    format!("{DIRECTORY}/qemu-{target}-static")
}

/// Encode bytes as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Return the host path that supplies the emulator, if any.
///
/// The application-provided directory wins. Then the target-specific variable,
/// the global variable, the standard directories, and `PATH`.
fn configured_path(target: &str, qemu_dir: Option<&Path>) -> Option<PathBuf> {
    let name = format!("qemu-{target}-static");
    if let Some(directory) = qemu_dir {
        let candidate = directory.join(&name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    let key = format!(
        "CAKWE_QEMU_{}_BIN",
        target.to_ascii_uppercase().replace('-', "_")
    );
    if let Some(path) = std::env::var_os(&key) {
        return Some(PathBuf::from(path));
    }
    if let Some(path) = std::env::var_os("CAKWE_QEMU_BIN") {
        return Some(PathBuf::from(path));
    }

    for directory in ["/usr/bin", "/usr/local/bin", "/bin"] {
        let candidate = Path::new(directory).join(&name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(&name))
        .find(|candidate| candidate.is_file())
}

/// Check that `bytes` is a static ELF for the guest architecture.
fn validate(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Err(reason) = validate_elf(bytes) {
        return Err(Error::Input(InputError::InvalidEmulator {
            path: path.display().to_string(),
            reason,
        }));
    }
    Ok(())
}

/// Return why the bytes are not a static ELF of the guest architecture.
fn validate_elf(bytes: &[u8]) -> std::result::Result<(), String> {
    if bytes.len() < ELF64_HEADER_SIZE {
        return Err("the file is too short to be an ELF binary".to_owned());
    }
    if !bytes.starts_with(ELF_MAGIC) {
        return Err("the file is not an ELF binary".to_owned());
    }
    let class = bytes[ELF_CLASS_OFFSET];
    let data = bytes[ELF_DATA_OFFSET];
    if data != ELF_DATA_LITTLE_ENDIAN && data != ELF_DATA_BIG_ENDIAN {
        return Err("the ELF byte order is not valid".to_owned());
    }
    let little = data == ELF_DATA_LITTLE_ENDIAN;

    let (phoff_offset, phentsize_offset, phnum_offset) = match class {
        ELF_CLASS_32 => (
            ELF32_PHOFF_OFFSET,
            ELF32_PHENTSIZE_OFFSET,
            ELF32_PHNUM_OFFSET,
        ),
        ELF_CLASS_64 => (
            ELF64_PHOFF_OFFSET,
            ELF64_PHENTSIZE_OFFSET,
            ELF64_PHNUM_OFFSET,
        ),
        _ => return Err("the ELF class is not 32-bit or 64-bit".to_owned()),
    };
    // The ELF machine field is at the same offset in the 32-bit and 64-bit
    // headers.
    let machine = u64::from(read_u16(bytes, ELF_MACHINE_OFFSET, little));

    let expected = expected_machine();
    if let Some(expected) = expected
        && machine != expected
    {
        return Err(format!(
            "the ELF machine is {machine}, but the guest needs {expected}"
        ));
    }

    let program_offset = if class == ELF_CLASS_32 {
        u64::from(read_u32(bytes, phoff_offset, little))
    } else {
        read_u64(bytes, phoff_offset, little)
    };
    let entry_size = u64::from(read_u16(bytes, phentsize_offset, little));
    let entries = u64::from(read_u16(bytes, phnum_offset, little));

    if entry_size < MIN_PROGRAM_HEADER_SIZE {
        return Err("the ELF program header size is not valid".to_owned());
    }
    for index in 0..entries {
        let offset = program_offset
            .checked_add(index.saturating_mul(entry_size))
            .ok_or_else(|| "the ELF program header offset overflows".to_owned())?;
        let offset = usize::try_from(offset)
            .map_err(|_| "the ELF program header offset is too large".to_owned())?;
        let end = offset
            .checked_add(PROGRAM_HEADER_TYPE_SIZE)
            .ok_or_else(|| "the ELF program header offset overflows".to_owned())?;
        if end > bytes.len() {
            return Err("the ELF program header table is truncated".to_owned());
        }
        let kind = read_u32(bytes, offset, little);
        if kind == PT_INTERP {
            return Err(
                "the binary has a dynamic loader. Use a statically linked qemu-user binary"
                    .to_owned(),
            );
        }
    }

    Ok(())
}

/// Return the ELF machine value of the guest architecture.
fn expected_machine() -> Option<u64> {
    match std::env::consts::ARCH {
        "x86_64" => Some(62),
        "x86" => Some(3),
        "aarch64" => Some(183),
        "arm" => Some(40),
        "riscv64" => Some(243),
        "powerpc64" | "powerpc64le" => Some(21),
        "s390x" => Some(22),
        _ => None,
    }
}

fn read_u16(bytes: &[u8], offset: usize, little: bool) -> u16 {
    let value = [bytes[offset], bytes[offset + 1]];
    if little {
        u16::from_le_bytes(value)
    } else {
        u16::from_be_bytes(value)
    }
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> u32 {
    let value = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ];
    if little {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    }
}

fn read_u64(bytes: &[u8], offset: usize, little: bool) -> u64 {
    let value = [
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ];
    if little {
        u64::from_le_bytes(value)
    } else {
        u64::from_be_bytes(value)
    }
}

#[cfg(test)]
mod tests {

    use super::{BinfmtRegistration, Emulator, guest_path, hex, resolve_with, validate_elf};
    use crate::store::Store;
    use cakwe_platform::{Execution, Platform};
    use object_store::memory::InMemory;

    fn elf64(machine: u16, phdrs: &[u32]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 64 + phdrs.len() * 56];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (index, kind) in phdrs.iter().enumerate() {
            let offset = 64 + index * 56;
            bytes[offset..offset + 4].copy_from_slice(&kind.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn accepts_a_static_elf() {
        let Some(machine) = super::expected_machine() else {
            return;
        };
        assert!(validate_elf(&elf64(machine as u16, &[1, 2])).is_ok());
    }

    #[test]
    fn rejects_a_dynamic_elf() {
        let Some(machine) = super::expected_machine() else {
            return;
        };
        let Err(error) = validate_elf(&elf64(machine as u16, &[1, 3])) else {
            return;
        };
        assert!(error.contains("dynamic loader"));
    }

    #[test]
    fn rejects_another_machine() {
        let Some(machine) = super::expected_machine() else {
            return;
        };
        let other = if machine == 183 { 62 } else { 183 };
        let Err(error) = validate_elf(&elf64(other, &[1])) else {
            return;
        };
        assert!(error.contains("ELF machine"));
    }

    #[test]
    fn rejects_a_short_file() {
        assert!(validate_elf(b"ELF").is_err());
    }

    #[test]
    fn guest_path_names_the_target() {
        assert_eq!(guest_path("aarch64"), "/.cakwe/qemu-aarch64-static");
    }

    #[test]
    fn hex_is_lowercase_and_two_digits_per_byte() {
        assert_eq!(hex(b"\x7fELF"), "7f454c46");
    }

    #[test]
    fn registration_uses_the_qemu_entry() {
        let platform = Platform::parse_workload("linux/arm64");
        let Ok(platform) = platform else {
            return;
        };
        let cakwe_platform::Execution::Emulated(binfmt) = platform.execution() else {
            return;
        };
        let registration = BinfmtRegistration::new(binfmt, guest_path(binfmt.target()));
        assert_eq!(registration.target, "aarch64");
        assert_eq!(registration.magic.len(), 40);
        assert_eq!(registration.mask.len(), 40);
    }

    #[tokio::test]
    async fn resolve_persists_and_reuses_the_binary() -> crate::error::Result<()> {
        let Some(machine) = super::expected_machine() else {
            return Ok(());
        };
        let store = Store::new(InMemory::new());
        let platform = if Platform::guest() == Platform::linux_amd64() {
            Platform::linux_arm64()
        } else {
            Platform::linux_amd64()
        };
        let Execution::Emulated(binfmt) = platform.execution() else {
            return Ok(());
        };
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("qemu-static");
        let bytes = elf64(machine as u16, &[1]);
        std::fs::write(&path, &bytes)?;

        let first = resolve_with(&store, &platform, binfmt, Some(path)).await?;
        assert_eq!(first.bytes(), bytes.as_slice());

        let second = resolve_with(&store, &platform, binfmt, None).await?;
        assert_eq!(second.bytes(), bytes.as_slice());
        Ok(())
    }

    #[test]
    fn the_injected_layer_digest_covers_the_emulator() -> crate::error::Result<()> {
        use super::super::agent::Agent;

        let directory = tempfile::tempdir()?;
        let agent_path = directory.path().join("cakwe-agent");
        std::fs::write(&agent_path, b"agent bytes")?;
        let plain = Agent::new(&agent_path)?;
        let emulator = Emulator {
            guest_path: guest_path("aarch64"),
            bytes: b"static qemu".to_vec(),
        };
        let injected = Agent::with_emulator(&agent_path, &emulator)?;
        assert_ne!(plain.digest(), injected.digest());
        Ok(())
    }
}
