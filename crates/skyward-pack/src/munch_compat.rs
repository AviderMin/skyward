use anyhow::{ensure, Context, Result};
use skyward_bootimg::{BootImage, Ramdisk};
use std::path::Path;

const PROGRAMS: [&str; 8] = [
    "system/bin/servicemanager",
    "system/bin/hwservicemanager",
    "system/bin/keystore2",
    "system/bin/fsck.f2fs",
    "vendor/bin/qseecomd",
    "vendor/bin/keymasterd",
    "vendor/bin/hw/android.hardware.keymaster@4.0-service-qti",
    "vendor/bin/hw/android.hardware.gatekeeper@1.0-service-qti",
];
const DESCRIPTIONS: [&str; 4] = [
    "system/etc/selinux/plat_service_contexts",
    "system/etc/selinux/plat_hwservice_contexts",
    "system/etc/vintf/manifest.xml",
    "system/etc/vintf/manifest/android.system.keystore2-service.xml",
];

/// Keep the recovery libraries and loader private. The stock init, loader,
/// first-stage ramdisk and vendor firmware outside the legacy TAs stay in use.
pub fn install(into: &mut Ramdisk, path: &Path) -> Result<()> {
    let donor = Ramdisk::decode(&BootImage::read(path)?.ramdisk).context("read the munch compatibility ramdisk")?;
    let entry = |name| donor.find(name).with_context(|| format!("the compatibility image has no {name}"));
    let config = entry("skyward/device.toml")?;
    ensure!(skyward_config::DeviceConfig::parse(std::str::from_utf8(&config.data)?)?.device.codename == "munch", "the compatibility image is not for munch");
    let props = std::str::from_utf8(&entry("prop.default")?.data)?;
    let sdk = props.lines().find_map(|line| line.strip_prefix("ro.build.version.sdk=")).context("the compatibility image has no Binder service manager API level")?;
    ensure!(sdk.parse::<u32>().is_ok(), "invalid compatibility service manager API level");
    into.add("skyward/compat/binder-sdk", 0o644, sdk.as_bytes().to_vec())?;
    into.add("skyward/ld/linker64", 0o755, entry("system/bin/linker64")?.data.clone())?;
    for src in PROGRAMS {
        let (_, name) = src.rsplit_once('/').expect("the program has a parent directory");
        into.add(&format!("skyward/compat/bin/{name}"), 0o755, use_private_loader(entry(src)?.data.clone()).with_context(|| format!("prepare {src}"))?)?;
    }
    into.link("system/bin/hwservicemanager", "/skyward/compat/bin/hwservicemanager")?;
    for path in DESCRIPTIONS {
        into.add(path, 0o644, entry(path)?.data.clone())?;
    }
    for file in &donor.entries {
        let path = &file.name;
        let Some((dir, name)) = path.strip_prefix("system/lib64/").map(|n| ("lib", n))
            .or_else(|| path.strip_prefix("vendor/lib64/").map(|n| ("vendor-lib", n)))
            .or_else(|| path.strip_prefix("vendor/firmware_mnt/image/").filter(|n| n.starts_with("keymaster") || n.starts_with("sp_keymaster")).map(|n| ("ta", n))) else { continue };
        ensure!(!name.split('/').any(|part| matches!(part, "" | "." | "..")), "invalid compatibility path {path}");
        let target = format!("skyward/compat/{dir}/{name}");
        match file.mode & 0o170000 {
            0o100000 => into.add(&target, file.mode & 0o777, file.data.clone())?,
            0o120000 => into.link(&target, std::str::from_utf8(&file.data)?)?,
            0o040000 => (),
            _ => anyhow::bail!("unsupported entry {path}"),
        }
    }
    ensure!(into.find("skyward/compat/lib/libkm_compat_service.so").is_some(), "the compatibility image lacks the Keymaster bridge");
    ensure!(into.find("skyward/compat/ta/keymaster.mdt").is_some(), "the compatibility image lacks the signed Keymaster firmware");
    into.add("system/etc/init/skyward-munch-compat.rc", 0o644, include_bytes!("munch_compat.rc").to_vec())
}

fn use_private_loader(mut elf: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(elf.starts_with(b"\x7fELF"), "expected an ELF program");
    let (at, len) = [b"/system/bin/bootstrap/linker64\0".as_slice(), b"/system/bin/linker64\0"]
        .into_iter()
        .find_map(|interp| elf.windows(interp.len()).position(|win| win == interp).map(|at| (at, interp.len())))
        .context("the compatibility program has no expected interpreter")?;
    let loader = b"/skyward/ld/linker64\0";
    elf[at..at + len].fill(0);
    elf[at..at + loader.len()].copy_from_slice(loader);
    Ok(elf)
}
