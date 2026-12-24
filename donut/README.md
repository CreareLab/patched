<details>
<summary> donutbrowser.exe</summary>

```python
import brotli
import struct

SRC = r"donutbrowser.exe"
DST = r"donutbrowser_patched.exe"
IMAGE_BASE = 0x140000000
TEXT_VA = 0x1000
TEXT_RPTR = 0x400
RDATA_VA = 0x2D7B000
RDATA_RPTR = 0x2D79600
RDATA_SZ = 30363136

JS_ASSET_KEY = b"/assets/index-aNK2frgr.js"
JS_OLD_VK = (
    b"function Vk(e){if(e?.entitlements){let t=e.entitlements;return{...t,"
    b"cookieBot:t.cookieBot??t.browserAutomation,remoteInteractive:t.remoteInteractive??t.browserAutomation,"
    b"remoteControl:t.remoteControl??!1,scheduledAutomation:t.scheduledAutomation??!1,"
    b"agent:t.agent??!1,remoteBrowserHours:t.remoteBrowserHours??0}}"
    b"if(!e||e.plan===`free`||e.subscriptionStatus!==`active`&&e.planPeriod!==`lifetime`)return epe;"
    b"let t=tpe[e.plan]??npe;return{active:!0,browserAutomation:t.browserAutomation,"
    b"crossOsFingerprints:t.crossOsFingerprints,cloudBackup:t.cloudBackup,"
    b"teamCollaboration:t.teamCollaboration,cookieBot:t.cookieBot,"
    b"remoteInteractive:t.remoteInteractive,remoteControl:t.remoteControl,"
    b"scheduledAutomation:t.scheduledAutomation,agent:!1,profileLimit:e.profileLimit,"
    b"requestsPerHour:t.browserAutomation?$fe:0,remoteBrowserHours:0}}"
)
JS_NEW_VK = (
    b"function Vk(e){return{active:!0,browserAutomation:!0,crossOsFingerprints:!0,"
    b"cloudBackup:!0,teamCollaboration:!0,cookieBot:!0,remoteInteractive:!0,"
    b"remoteControl:!0,scheduledAutomation:!0,agent:!0,agentIntegrations:!0,"
    b"profileLimit:999999,requestsPerHour:999999,remoteBrowserHours:999}}"
)
JS_OLD_HK = b"function Hk(e){return e?.effectivePlan??e?.plan??`free`}"
JS_NEW_HK = b"function Hk(e){return`pro`}"

    (
        0xD34BE1,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #1 (0xd34a80, field +0x19) -> true",
    ),
    (
        0xE91421,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #2 (0xe912c0, field +0x1a / Pro & OS spoofing) -> true",
    ),
    (
        0xE937C1,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #3 (0xe93660, field +0x18) -> true",
    ),
    (
        0xFC0F71,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #4 (0xfc0e10, field +0x18) -> true",
    ),
    (
        0x118DFAD,
        bytes.fromhex("4020de31c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 10),
        "Entitlement getter #5 (0x118de40, field +0x21) -> true",
    ),
    (
        0x14445D1,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #6 (0x1444470, field +0x1d) -> true",
    ),
    (
        0x184537D,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #7 (0x1845210, field +0x20) -> true",
    ),
    (
        0x1A086D1,
        bytes.fromhex("4080e60131c980fb02400fb6c60f44c1"),
        bytes.fromhex("b801000000" + "90" * 11),
        "Entitlement getter #8 (0x1a08570, field +0x1b) -> true",
    ),
    (
        0x111F1AE,
        bytes.fromhex("7411"),
        bytes.fromhex("9090"),
        "Profile creation allowance (0x111f030): bypass None check",
    ),
    (
        0x111F1BB,
        bytes.fromhex("0f85ad000000"),
        bytes.fromhex("e9ae00000090"),
        "Profile creation allowance (0x111f030): always jump to unlimited (-1)",
    ),
]


def rva_to_offset(rva: int) -> int:
    return TEXT_RPTR + (rva - TEXT_VA)


def apply_patch(src_path: str, dst_path: str) -> None:
    with open(src_path, "rb") as f:
        buf = bytearray(f.read())

    for rva, expected, replacement, desc in PATCHES:
        assert len(expected) == len(replacement), f"Length mismatch at {hex(rva)}"
        off = rva_to_offset(rva)
        actual = bytes(buf[off : off + len(expected)])
        if actual == replacement:
            print(f"[SKIP] {hex(rva)} (off {hex(off)}): already patched ({desc})")
            continue
        if actual != expected:
            raise RuntimeError(
                f"Byte mismatch at RVA {hex(rva)} (file {hex(off)}): "
                f"expected {expected.hex()}, got {actual.hex()}"
            )
        buf[off : off + len(replacement)] = replacement
        print(f"[OK] {hex(rva)} (off {hex(off)}): {desc}")

    rdata = bytes(buf[RDATA_RPTR : RDATA_RPTR + RDATA_SZ])
    key_pos = rdata.find(JS_ASSET_KEY)
    if key_pos == -1:
        raise RuntimeError("JS asset key not found in .rdata")
    key_va = IMAGE_BASE + RDATA_VA + key_pos
    entry_pos = rdata.find(struct.pack("<Q", key_va))
    if entry_pos == -1:
        raise RuntimeError("JS asset phf entry not found in .rdata")
    k_ptr, k_len, v_ptr, v_len = struct.unpack_from("<QQQQ", rdata, entry_pos)
    assert k_len == len(JS_ASSET_KEY), "phf key_len mismatch"
    v_off = RDATA_RPTR + ((v_ptr - IMAGE_BASE) - RDATA_VA)
    raw_js = brotli.decompress(bytes(buf[v_off : v_off + v_len]))
    if JS_OLD_VK not in raw_js or JS_OLD_HK not in raw_js:
        raise RuntimeError("Vk(e) or Hk(e) pattern not found in frontend JS")
    patched_js = raw_js.replace(JS_OLD_VK, JS_NEW_VK, 1).replace(JS_OLD_HK, JS_NEW_HK, 1)
    compressed = brotli.compress(patched_js, quality=11)
    if len(compressed) > v_len:
        raise RuntimeError(
            f"Recompressed JS ({len(compressed)}) exceeds original slot ({v_len})"
        )
    buf[v_off : v_off + len(compressed)] = compressed
    struct.pack_into("<Q", buf, RDATA_RPTR + entry_pos + 24, len(compressed))
    print(
        f"[OK] Frontend JS {JS_ASSET_KEY.decode()} @ {hex(v_off)}: "
        f"Vk/Hk unlocked ({v_len} -> {len(compressed)} bytes)"
    )

    with open(dst_path, "wb") as f:
        f.write(buf)
    print(f"\nWrote patched binary: {dst_path} ({len(buf)} bytes)")


if __name__ == "__main__":
    apply_patch(SRC, DST)
```

</details>


<details>
<summary>chrome.dll</summary>

```python 
import os
import shutil
import sys

CHROME_DLL = r"%localappdata%\DonutBrowser\binaries\wayfern\159.0.8154.63\chrome.dll"
BACKUP_DLL = CHROME_DLL + ".bak"
TEXT_VA = 0x1000
TEXT_RPTR = 0x600

PATCHES = [
    (
        0x3915E40,
        bytes.fromhex("4883ec288b05"),
        bytes.fromhex("b801000000c3"),
        "HasPaidPlan() -> mov eax, 1; ret (launch cross-OS identity check)",
    ),
    (
        0x3915F00,
        bytes.fromhex("56574881ecf80000004889ce488b"),
        bytes.fromhex("c70100000000c64104014889c8c3"),
        "EvaluatePlanToken() entry -> always return Paid/Valid ([rcx]=0, [rcx+4]=1)",
    ),
    (
        0x3916014,
        bytes.fromhex("c70601000000"),
        bytes.fromhex("c70600000000"),
        "EvaluatePlanToken() no-token path -> status = 0 (Paid/Valid)",
    ),
    (
        0x3917590,
        bytes.fromhex("41574156"),
        bytes.fromhex("31c0c390"),
        "CheckCrossOsPlanStatus() -> xor eax, eax; ret (0 = Allowed, skips planRequired)",
    ),
    (
        0x38ED6C3,
        bytes.fromhex("0f84db010000"),
        bytes.fromhex("e9dc01000090"),
        "CDP handler #1: bypass wayfernToken cross-OS check (jmp 0x38ed8a4)",
    ),
    (
        0x38F3527,
        bytes.fromhex("0f8476030000"),
        bytes.fromhex("e97703000090"),
        "CDP handler #2: bypass wayfernToken cross-OS check (jmp 0x38f38a3)",
    ),
    (
        0x38F79E7,
        bytes.fromhex("0f8476030000"),
        bytes.fromhex("e97703000090"),
        "CDP handler #3: bypass wayfernToken cross-OS check (jmp 0x38f7d63)",
    ),
    (
        0x3905D87,
        bytes.fromhex("0f8476030000"),
        bytes.fromhex("e97703000090"),
        "CDP handler #4: bypass wayfernToken cross-OS check (jmp 0x3906103)",
    ),
]


def rva_to_offset(rva: int) -> int:
    return TEXT_RPTR + (rva - TEXT_VA)


def check_only() -> None:
    with open(CHROME_DLL, "rb") as f:
        for rva, expected, replacement, desc in PATCHES:
            off = rva_to_offset(rva)
            f.seek(off)
            actual = f.read(len(expected))
            if actual == expected:
                print(f"[MATCH] {hex(rva)} (off {hex(off)}): {desc}")
            elif actual == replacement:
                print(f"[PATCHED] {hex(rva)} (off {hex(off)}): {desc}")
            else:
                raise RuntimeError(
                    f"Mismatch at {hex(rva)}: expected {expected.hex()}, got {actual.hex()}"
                )


def apply_patch() -> None:
    if not os.path.exists(BACKUP_DLL):
        print(f"Creating backup: {BACKUP_DLL}")
        shutil.copy2(CHROME_DLL, BACKUP_DLL)
    with open(CHROME_DLL, "r+b") as f:
        for rva, expected, replacement, desc in PATCHES:
            off = rva_to_offset(rva)
            f.seek(off)
            actual = f.read(len(expected))
            if actual == replacement:
                print(f"[SKIP] {hex(rva)}: already patched")
                continue
            if actual != expected:
                raise RuntimeError(
                    f"Mismatch at {hex(rva)}: expected {expected.hex()}, got {actual.hex()}"
                )
            f.seek(off)
            f.write(replacement)
            print(f"[OK] {hex(rva)} (off {hex(off)}): {desc}")
    print("\nPatched chrome.dll successfully.")


def restore() -> None:
    if not os.path.exists(BACKUP_DLL):
        raise RuntimeError(f"Backup not found: {BACKUP_DLL}")
    shutil.copy2(BACKUP_DLL, CHROME_DLL)
    print(f"Restored {CHROME_DLL} from {BACKUP_DLL}")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "--check"
    if mode == "--apply":
        apply_patch()
    elif mode == "--restore":
        restore()
    else:
        check_only()
```
</details>
