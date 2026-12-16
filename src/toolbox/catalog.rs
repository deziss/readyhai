//! The built-in curated catalog of third-party tool repositories.
//!
//! Every entry was verified against the remote before shipping: the URL resolves, the
//! pin is the repository's real default branch (or a real tag), and the license is
//! whatever the repository's own LICENSE file states. Where the license could not be
//! confirmed from the file itself it is `"unknown"` — the catalog never guesses.
//!
//! Like the rest of the registry this is inert metadata: nothing here is cloned,
//! built or executed until an operator asks per tool.

use super::registry::{SourceKind, ToolSource};
use SourceKind::*;

/// Raw catalog form, kept as a compact const table; [`builtin_catalog`] turns it into
/// owned [`ToolSource`]s.
struct Entry {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    url: &'static str,
    ref_pin: &'static str,
    kind: SourceKind,
    license: &'static str,
    tags: &'static [&'static str],
    cmd: Option<&'static str>,
}

const ENTRIES: &[Entry] = &[
    // ---- exploitation frameworks and libraries --------------------------------
    Entry {
        id: "metasploit-framework",
        name: "Metasploit Framework",
        description: "The penetration testing framework: exploits, post modules, encoders, evasion.",
        url: "https://github.com/rapid7/metasploit-framework",
        ref_pin: "master",
        kind: Exploitation,
        // LICENSE header block: "License: BSD-3-clause" for Files: *
        license: "BSD-3-Clause",
        tags: &["framework", "modules", "ruby"],
        cmd: Some("msfconsole"),
    },
    Entry {
        id: "pwntools",
        name: "pwntools",
        description: "CTF framework and exploit-development library for shellcode and remote pwnables.",
        url: "https://github.com/Gallopsled/pwntools",
        ref_pin: "dev",
        kind: Exploitation,
        // LICENSE-pwntools.txt is MIT for the main library with GPL/BSD third-party parts
        license: "MIT",
        tags: &["python", "ctf", "shellcode"],
        cmd: Some("python -m pwn"),
    },
    Entry {
        id: "impacket",
        name: "Impacket",
        description: "Python classes for network protocols: SMB/MSRPC, Kerberos, NTLM, AD attacks.",
        url: "https://github.com/fortra/impacket",
        ref_pin: "master",
        kind: Exploitation,
        // Custom "Impacket" license (Apache-1.0 style, entity-renamed): not a plain SPDX id
        license: "unknown",
        tags: &["python", "active-directory", "smb"],
        cmd: Some("psexec.py"),
    },
    Entry {
        id: "ysoserial",
        name: "ysoserial",
        description: "Generating Java deserialization-payload gadget chains.",
        url: "https://github.com/frohoff/ysoserial",
        ref_pin: "master",
        kind: Exploitation,
        license: "MIT",
        tags: &["java", "deserialization"],
        cmd: Some("ysoserial"),
    },
    Entry {
        id: "traitor",
        name: "traitor",
        description: "Automated Linux privilege-escalation exploitation scanner.",
        url: "https://github.com/liamg/traitor",
        ref_pin: "main",
        kind: Exploitation,
        license: "MIT",
        tags: &["linux", "privesc", "go"],
        cmd: Some("traitor"),
    },
    // ---- binary-exploitation helpers -------------------------------------------
    Entry {
        id: "ropgadget",
        name: "ROPgadget",
        description: "Search ROP/JOP gadgets and extract executable segments from binaries.",
        url: "https://github.com/JonathanSalwan/ROPgadget",
        ref_pin: "master",
        kind: Exploitation,
        // LICENSE_BSD.txt: 3-clause BSD
        license: "BSD-3-Clause",
        tags: &["rop", "python", "binutils"],
        cmd: Some("ROPgadget"),
    },
    Entry {
        id: "ropper",
        name: "Ropper",
        description: "Binary analysis and gadget-finding (ROPgadget successor-style, one executable).",
        url: "https://github.com/sashs/Ropper",
        ref_pin: "master",
        kind: Exploitation,
        license: "BSD-3-Clause",
        tags: &["rop", "python", "binary-analysis"],
        cmd: Some("ropper"),
    },
    Entry {
        id: "pwndbg",
        name: "pwndbg",
        description: "GDB/LLDB plugin that simplifies reverse-engineering and exploitation.",
        url: "https://github.com/pwndbg/pwndbg",
        ref_pin: "dev",
        kind: Exploitation,
        license: "MIT",
        tags: &["gdb-plugin", "debugger", "python"],
        cmd: None,
    },
    Entry {
        id: "gef",
        name: "GEF",
        description: "GDB Multiarch Payload — multi-architecture gdb helper for exploitation.",
        url: "https://github.com/hugsy/gef",
        ref_pin: "main",
        kind: Exploitation,
        license: "MIT",
        tags: &["gdb-plugin", "debugger", "python"],
        cmd: None,
    },
    // ---- payloads & cheat-sheets ------------------------------------------------
    Entry {
        id: "payloadsallthethings",
        name: "Payloads All The Things",
        description: "Security-cheatsheet repository of attack payloads and bypasses.",
        url: "https://github.com/swisskyrepo/PayloadsAllTheThings",
        ref_pin: "master",
        kind: Payloads,
        license: "MIT",
        tags: &["cheatsheet", "web", "payloads"],
        cmd: None,
    },
    // ---- kernel / privesc research ----------------------------------------------
    Entry {
        id: "how2heap",
        name: "how2heap",
        description: "Implementations of GNU malloc techniques for those who want to learn them.",
        url: "https://github.com/shellphish/how2heap",
        ref_pin: "master",
        kind: Kernel,
        license: "MIT",
        tags: &["heap", "glibc", "research"],
        cmd: None,
    },
    Entry {
        id: "windows-kernel-exploits",
        name: "windows-kernel-exploits",
        description: "Windows kernel privilege-escalation CVE collection with writeups.",
        url: "https://github.com/SecWiki/windows-kernel-exploits",
        ref_pin: "master",
        kind: Kernel,
        license: "MIT",
        tags: &["windows", "privesc", "cve"],
        cmd: None,
    },
    Entry {
        id: "linux-kernel-exploits",
        name: "linux-kernel-exploits",
        description: "Linux kernel privilege-escalation CVE collection with writeups.",
        url: "https://github.com/SecWiki/linux-kernel-exploits",
        ref_pin: "master",
        kind: Kernel,
        license: "MIT",
        tags: &["linux", "privesc", "cve"],
        cmd: None,
    },
    Entry {
        id: "linux-kernel-exploitation",
        name: "linux-kernel-exploitation",
        description: "Curated Linux kernel exploitation: LPE CVEs, heap exploits, CTF challenges.",
        url: "https://github.com/xairy/linux-kernel-exploitation",
        ref_pin: "master",
        kind: Kernel,
        license: "CC-BY-4.0",
        tags: &["linux", "research", "curated-list"],
        cmd: None,
    },
    // ---- reference collections ----------------------------------------------------
    Entry {
        id: "exploitdb",
        name: "Exploit-DB",
        description: "Offensive Security Exploit-DB official exploits repository.",
        url: "https://github.com/offensive-security/exploitdb",
        ref_pin: "master",
        kind: Reference,
        license: "GPL-2.0",
        tags: &["exploits", "archive"],
        cmd: Some("searchsploit"),
    },
    Entry {
        id: "exploitdb-papers",
        name: "Exploit-DB Papers",
        description: "Offensive Security Exploit-DB papers and magazines repository.",
        url: "https://github.com/offensive-security/exploitdb-papers",
        ref_pin: "master",
        kind: Reference,
        license: "GPL-2.0",
        tags: &["papers", "archive"],
        cmd: None,
    },
    Entry {
        id: "ctf-all-in-one",
        name: "CTF-All-In-One",
        description: "Summary of common CTF challenge types and quick-start guidance.",
        url: "https://github.com/firmianay/CTF-All-In-One",
        ref_pin: "master",
        kind: Reference,
        license: "CC-BY-SA-4.0",
        tags: &["ctf", "curated-list"],
        cmd: None,
    },
    // ---- recon & vulnerability scanners -------------------------------------------
    Entry {
        id: "k8tools",
        name: "K8tools",
        description: "Internal-network reconnaissance and attack toolset (C#).",
        url: "https://github.com/k8gege/K8tools",
        ref_pin: "master",
        kind: Exploitation,
        license: "MIT",
        tags: &["internal", "csharp", "scanner"],
        cmd: None,
    },
    Entry {
        id: "ladon",
        name: "Ladon",
        description: "Network reconnaissance and asset mapping toolset.",
        url: "https://github.com/k8gege/Ladon",
        ref_pin: "master",
        kind: Recon,
        license: "MIT",
        tags: &["nmap", "internal", "csharp"],
        cmd: None,
    },
    Entry {
        id: "autosploit",
        name: "AutoSploit",
        description: "Automated mass-exploitation: Shodan/CS queries piped into Metasploit.",
        url: "https://github.com/NullArray/AutoSploit",
        ref_pin: "master",
        kind: Recon,
        license: "GPL-3.0",
        tags: &["shodan", "metasploit", "automation"],
        cmd: Some("AutoSploit"),
    },
    Entry {
        id: "wesng",
        name: "Windows Exploit Suggester - Next Generation",
        description: "Missing-patch and privesc-vulnerability finder for Windows builds.",
        url: "https://github.com/bitsadmin/wesng",
        ref_pin: "master",
        kind: Recon,
        license: "BSD-3-Clause",
        tags: &["windows", "patches", "python"],
        cmd: Some("wes.py"),
    },
    Entry {
        id: "kscan",
        name: "kscan",
        description: "Simple flexible active reconnaissance scanner with brute-force modules.",
        url: "https://github.com/lcvvvv/kscan",
        ref_pin: "master",
        kind: Recon,
        license: "GPL-3.0",
        tags: &["scanner", "go", "brute-force"],
        cmd: Some("kscan"),
    },
    Entry {
        id: "vulscan",
        name: "vulscan",
        description: "Nmap NSE script that flags vulnerabilities from service banners.",
        url: "https://github.com/scipag/vulscan",
        ref_pin: "master",
        kind: Recon,
        // repository ships no LICENSE file
        license: "unknown",
        tags: &["nmap", "nse"],
        cmd: None,
    },
    Entry {
        id: "vulmap",
        name: "vulmap",
        description: "Vulnerability scanner and version detector (CMS/web fingerprinting).",
        url: "https://github.com/zhzyker/vulmap",
        ref_pin: "main",
        kind: Recon,
        license: "GPL-3.0",
        tags: &["web", "fingerprint", "go"],
        cmd: Some("vulmap"),
    },
    // ---- appliances / C2 / installers ----------------------------------------------
    Entry {
        id: "yakit",
        name: "Yakit",
        description: "All-in-one security platform: MITM proxy, DSL engine, plugins.",
        url: "https://github.com/yaklang/yakit",
        ref_pin: "master",
        kind: Appliance,
        license: "AGPL-3.0",
        tags: &["proxy", "platform", "gui"],
        cmd: Some("yakit"),
    },
    Entry {
        id: "ghost",
        name: "Ghost",
        description: "Multi-purpose penetration framework / C2 (Ghostframework).",
        url: "https://github.com/EntySec/Ghost",
        ref_pin: "main",
        kind: Appliance,
        license: "MIT",
        tags: &["c2", "framework", "python"],
        cmd: Some("ghost"),
    },
    Entry {
        id: "sideinstaller",
        name: "SideInstaller",
        description: "Tool for sideloading iOS App Store applications.",
        url: "https://github.com/FrizzleM/SideInstaller",
        ref_pin: "main",
        kind: Appliance,
        // custom "SideInstaller License"
        license: "unknown",
        tags: &["ios", "sideload"],
        cmd: None,
    },
    // ---- mobile (Android) ------------------------------------------------------------
    Entry {
        id: "phonesploit-pro",
        name: "PhoneSploit-Pro",
        description: "Automated ADB-based Android pentesting toolkit.",
        url: "https://github.com/AzeemIdrisi/PhoneSploit-Pro",
        ref_pin: "main",
        kind: Mobile,
        license: "GPL-3.0",
        tags: &["android", "adb"],
        cmd: Some("PhoneSploit-Pro"),
    },
    Entry {
        id: "androrat",
        name: "AndroRAT",
        description: "Android client/server remote administration tool (research).",
        url: "https://github.com/karma9874/AndroRAT",
        ref_pin: "master",
        kind: Mobile,
        license: "MIT",
        tags: &["android", "rat", "java"],
        cmd: None,
    },
    // ---- Apple / checkm8-era tooling ----------------------------------------------------
    Entry {
        id: "checkm8-pongoos",
        name: "PongoOS",
        description: "checkm8-era userspace for A7-A11 devices (checkra1n companion).",
        url: "https://github.com/checkra1n/PongoOS",
        ref_pin: "master",
        kind: Apple,
        // LICENSE.md marks the project MIT except bundled third-party code
        license: "MIT",
        tags: &["checkm8", "bootrom", "c"],
        cmd: None,
    },
    Entry {
        id: "ipwndfu",
        name: "ipwndfu",
        description: "checkm8/iBoot exploit tool (ipwd) by axi0mX.",
        url: "https://github.com/axi0mX/ipwndfu",
        ref_pin: "master",
        kind: Apple,
        license: "GPL-3.0",
        tags: &["checkm8", "ipwn", "python"],
        cmd: None,
    },
    Entry {
        id: "libimobiledevice",
        name: "libimobiledevice",
        description: "Legitimate cross-platform library for communicating with iOS devices.",
        url: "https://github.com/libimobiledevice/libimobiledevice",
        ref_pin: "master",
        kind: Apple,
        license: "LGPL-2.1",
        tags: &["ios", "usbmux", "c"],
        cmd: Some("idevice_id"),
    },
    Entry {
        id: "pymobiledevice3",
        name: "pymobiledevice3",
        description: "Pure-Python Apple-device implementation: instruments, lockdown, DVT.",
        url: "https://github.com/doronz88/pymobiledevice3",
        ref_pin: "master",
        kind: Apple,
        license: "GPL-3.0",
        tags: &["ios", "python", "instruments"],
        cmd: Some("pymobiledevice3"),
    },
    Entry {
        id: "palera1n",
        name: "palera1n",
        description: "A11-or-below checkm8 jailbreak loader for newer iOS.",
        url: "https://github.com/palera1n/palera1n",
        ref_pin: "main",
        kind: Apple,
        license: "MIT",
        tags: &["checkm8", "jailbreak"],
        cmd: None,
    },
];

/// The built-in curated catalog. Every pin is a branch or tag verified to exist on the
/// remote at the time of adding; every license comes from the repository's own license
/// file (or `"unknown"` when the file does not state a confidence-worthy SPDX id).
pub fn builtin_catalog() -> Vec<ToolSource> {
    ENTRIES
        .iter()
        .map(|e| ToolSource {
            id: e.id.to_string(),
            name: e.name.to_string(),
            description: e.description.to_string(),
            url: e.url.to_string(),
            ref_or_commit: e.ref_pin.to_string(),
            kind: e.kind,
            license: e.license.to_string(),
            tags: e.tags.iter().map(|t| t.to_string()).collect(),
            cmd: e.cmd.map(str::to_string),
        })
        .collect()
}

/// Look up a built-in source by id.
pub fn find_builtin(id: &str) -> Option<ToolSource> {
    builtin_catalog().into_iter().find(|s| s.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolbox::registry::{valid_ref_name, valid_source_url};

    #[test]
    fn catalog_table_compiles_and_is_populated() {
        assert!(ENTRIES.len() >= 30);
    }

    #[test]
    fn every_builtin_is_well_formed() {
        let mut seen = std::collections::HashSet::new();
        for s in builtin_catalog() {
            assert!(
                crate::toolbox::registry::valid_tool_id(&s.id),
                "id {:?}",
                s.id
            );
            assert!(seen.insert(s.id.clone()), "duplicate id {}", s.id);
            assert!(valid_source_url(&s.url), "url {}", s.url);
            assert!(valid_ref_name(&s.ref_or_commit), "ref {}", s.ref_or_commit);
            assert!(!s.license.is_empty(), "license empty for {}", s.id);
            assert!(!s.name.is_empty() && !s.description.is_empty());
        }
    }
}
