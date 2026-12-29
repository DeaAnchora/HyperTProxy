from __future__ import annotations

import shutil
import struct
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
MODULE_DIR = ROOT / "ksu_module" / "module"
DIST_DIR = ROOT / "dist"
PREBUILT_MIHOMO = ROOT / "prebuilt" / "mihomo"
RELEASE_APK = ROOT / "app" / "build" / "outputs" / "apk" / "release" / "app-release.apk"

EXPECTED_FILES = (
    "module.prop",
    "customize.sh",
    "service.sh",
    "uninstall.sh",
    "action.sh",
    "bin/common.sh",
    "bin/config_merge.sh",
    "bin/tproxy_rules.sh",
    "bin/tproxy_guard.sh",
    "bin/tproxy_ctl.sh",
    "bin/mihomo",
    "bin/hyper_tproxy_app.apk",
)


def validate_elf_arm64(raw: bytes) -> None:
    if len(raw) < 20 or raw[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF magic for bin/mihomo")
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class != 2 or ei_data != 1:
        raise ValueError(f"Expected ELF64 little-endian binary, got class={ei_class}, data={ei_data}")
    e_machine = struct.unpack("<H", raw[18:20])[0]
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"Expected AArch64 (183) ELF binary, got e_machine={e_machine}")


def validate_apk(raw: bytes) -> None:
    if not raw.startswith(b"PK\x03\x04"):
        raise ValueError("Invalid APK ZIP magic")


def build() -> tuple[Path, Path]:
    if not PREBUILT_MIHOMO.is_file():
        raise FileNotFoundError(f"Missing prebuilt Mihomo binary: {PREBUILT_MIHOMO}")
    if not RELEASE_APK.is_file():
        raise FileNotFoundError(f"Missing built release APK: {RELEASE_APK}")

    mihomo_bytes = PREBUILT_MIHOMO.read_bytes()
    validate_elf_arm64(mihomo_bytes)

    apk_bytes = RELEASE_APK.read_bytes()
    validate_apk(apk_bytes)

    target_mihomo = MODULE_DIR / "bin" / "mihomo"
    target_apk = MODULE_DIR / "bin" / "hyper_tproxy_app.apk"
    target_mihomo.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(PREBUILT_MIHOMO, target_mihomo)
    shutil.copy2(RELEASE_APK, target_apk)

    contents: dict[str, bytes] = {}
    for path in MODULE_DIR.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(MODULE_DIR).as_posix()
        if rel not in EXPECTED_FILES or path.is_symlink():
            raise ValueError(f"Unexpected file inside module directory: {rel}")
        raw = path.read_bytes()
        if rel == "bin/mihomo":
            validate_elf_arm64(raw)
            contents[rel] = raw
        elif rel == "bin/hyper_tproxy_app.apk":
            validate_apk(raw)
            contents[rel] = raw
        else:
            # Enforce UTF-8 without BOM and strict Unix LF line endings
            normalized = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
            if raw != normalized:
                path.write_bytes(normalized)
            contents[rel] = normalized

    missing = set(EXPECTED_FILES) - set(contents)
    if missing:
        raise ValueError(f"Missing required module files: {sorted(missing)}")

    prop_lines = contents["module.prop"].decode("utf-8").splitlines()
    versions = [line[8:] for line in prop_lines if line.startswith("version=")]
    if len(versions) != 1 or not versions[0].startswith("v"):
        raise ValueError(f"Invalid version in module.prop: {versions}")
    version = versions[0]

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    dist_apk = DIST_DIR / f"HyperTProxy-{version}.apk"
    shutil.copy2(RELEASE_APK, dist_apk)

    dist_zip = DIST_DIR / f"mihomo_tproxy_ksu-{version}.zip"
    with ZipFile(dist_zip, "w") as zf:
        for rel in EXPECTED_FILES:
            info = ZipInfo(rel)
            info.create_system = 3  # Unix
            is_exec = rel.endswith(".sh") or rel == "bin/mihomo"
            info.external_attr = (0o100755 if is_exec else 0o100644) << 16
            zf.writestr(info, contents[rel], compress_type=ZIP_DEFLATED)

    return dist_zip, dist_apk


if __name__ == "__main__":
    zip_path, apk_path = build()
    print(f"ZIP: {zip_path} ({zip_path.stat().st_size} bytes)")
    print(f"APK: {apk_path} ({apk_path.stat().st_size} bytes)")
