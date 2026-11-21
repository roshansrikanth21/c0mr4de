"""RedTeam-Tools index - a structured, instant-lookup catalog of known red-team
tools by ATT&CK-style category, seeded from A-poc/RedTeam-Tools (github.com/
A-poc/RedTeam-Tools), a curated link-list (no runnable code of its own - every
entry points at an upstream project).

Why a seeded dataset instead of a live scraper: the source is a slow-changing
curated README (last touched 2022-23), already fully read and categorized by
hand for this build. A scraper that re-parses its markdown headings on every
refresh would be more code for a dataset that barely moves; `--refresh-note`
below documents how to re-pull it later if the upstream list grows.

This fills a real gap in c0mr4de's existing tool coverage: recon, payload
generation, and local privesc are already covered by webrecon/payloads/
exploitdb/cveintel + the RAG store. This index adds the categories c0mr4de had
nothing for - AD/Kerberos, credential access, lateral movement, C2, and
password-attack tooling - as a reference layer (tool name + what it does +
upstream link), the same way bug_class_intel/top_bug_classes (tools/intelmap.py)
answer "what does a real bug look like" instead of running an exploit.

    py -m c0mr4de.memory.redteam_tools --build   # (re)write the structured index
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

DEFAULT_OUT = Path("workspace/redteam-tools")

# {category: [(name, one-line note, upstream link or ""), ...]}
# Source: github.com/A-poc/RedTeam-Tools README.md, read in full 2026-11-22.
_CATALOG: dict[str, list[tuple[str, str, str]]] = {
    "Reconnaissance": [
        ("SpiderFoot", "OSINT automation across 200+ data sources", "https://github.com/smicallef/spiderfoot"),
        ("reconftw", "automated recon: subdomains, ports, vuln scanning, nuclei", "https://github.com/six2dez/reconftw"),
        ("subzy", "subdomain takeover vulnerability checker", "https://github.com/LukaSikic/subzy"),
        ("smtp-user-enum", "SMTP VRFY/EXPN/RCPT username enumeration", ""),
        ("CloudBrute", "multi-cloud storage/app name brute force (AWS/Azure/GCP/DO)", "https://github.com/0xsha/CloudBrute"),
        ("dnsrecon", "DNS enumeration and zone transfer checks", "https://github.com/darkoperator/dnsrecon"),
        ("AORT", "all-in-one OSINT/recon tool", ""),
        ("spoofcheck", "checks a domain for SPF/DMARC spoofability", "https://github.com/BishopFox/spoofcheck"),
        ("AWSBucketDump", "S3 bucket enumeration and open-bucket content dump", "https://github.com/jordanpotti/AWSBucketDump"),
        ("GitHarvester", "secret/credential hunting across GitHub", ""),
        ("truffleHog", "git history secret scanner (regex + entropy)", "https://github.com/trufflesecurity/trufflehog"),
        ("enum4linux", "SMB/NetBIOS enumeration against Windows/Samba", ""),
        ("Metabigor", "OSINT without API keys: ASN/org, reverse whois, GA id", "https://github.com/j3ssie/metabigor"),
        ("Gitrob", "GitHub org secret/sensitive-file reconnaissance", ""),
        ("gowitness", "web screenshot utility for recon triage", "https://github.com/sensepost/gowitness"),
    ],
    "Initial Access": [
        ("CredMaster", "rotating-IP password spraying via AWS API Gateway proxies (needs AWS keys)", "https://github.com/knavesec/CredMaster"),
        ("TREVORspray", "Microsoft 365/Azure AD password spraying + OneDrive user enum", "https://github.com/blacklanternsecurity/trevorspray"),
        ("CUPP", "profile-based targeted wordlist generator", "https://github.com/Mebus/cupp"),
        ("Social-Engineer Toolkit", "phishing/social-engineering campaign framework", "https://github.com/trustedsec/social-engineer-toolkit"),
        ("Hydra", "network login brute-forcer (SSH/FTP/HTTP/...)", "https://github.com/vanhauser-thc/thc-hydra"),
        ("SquarePhish", "OAuth device-code phishing against Microsoft 365", ""),
        ("King Phisher", "phishing campaign toolkit", "https://github.com/rsmusllp/king-phisher"),
    ],
    "Persistence": [
        ("Impacket", "Python SMB/Kerberos/MSRPC protocol library and attack scripts", "https://github.com/fortra/impacket"),
        ("Empire", "post-exploitation C2 with PowerShell/Python agents", "https://github.com/BC-SECURITY/Empire"),
        ("ligolo-ng", "tun-interface based pivoting/tunneling", "https://github.com/nicocha30/ligolo-ng"),
    ],
    "Privilege Escalation": [
        ("LinPEAS", "Linux local privesc enumeration script", "https://github.com/carlospolop/PEASS-ng"),
        ("WinPEAS", "Windows local privesc enumeration script", "https://github.com/carlospolop/PEASS-ng"),
        ("Certify", "AD CS abuse: find vulnerable templates, request certs as another principal", "https://github.com/GhostPack/Certify"),
        ("Get-GPPPassword", "extracts cpassword secrets from SYSVOL Group Policy Preferences", ""),
        ("Sherlock / Watson", "Windows missing-patch privesc finders", ""),
        ("ADFSDump", "dumps AD FS configuration/token-signing certs", ""),
    ],
    "Credential Access": [
        ("Mimikatz", "Windows credential/ticket extraction from LSASS", "https://github.com/gentilkiwi/mimikatz"),
        ("LaZagne", "cross-platform stored-credential extraction", "https://github.com/AlessandroZ/LaZagne"),
        ("hashcat", "GPU-accelerated password/hash cracker", "https://github.com/hashcat/hashcat"),
        ("John the Ripper", "CPU password/hash cracker", "https://github.com/openwall/john"),
        ("nanodump", "minidump of LSASS with evasion options", "https://github.com/helpsystems/nanodump"),
        ("MailSniper", "Exchange/OWA/EWS mailbox search + password spraying module", "https://github.com/dafthack/MailSniper"),
        ("dploot", "Python DPAPI secret extraction (impacket-based)", "https://github.com/login-securite/DPLoot"),
        ("PCredz", "credential extraction from pcap/live traffic", ""),
    ],
    "Discovery": [
        ("PingCastle", "AD security assessment and risk scoring", "https://github.com/vletoux/pingcastle"),
        ("Seatbelt", "Windows host/security-posture enumeration", "https://github.com/GhostPack/Seatbelt"),
        ("ADRecon", "AD environment enumeration/reporting", "https://github.com/adrecon/ADRecon"),
        ("adidnsdump", "dumps AD-integrated DNS zones", "https://github.com/dirkjanm/adidnsdump"),
        ("kerbrute", "Kerberos user enumeration, password spraying, brute force (Go, pre-auth)", "https://github.com/ropnop/kerbrute"),
    ],
    "Lateral Movement": [
        ("CrackMapExec", "Python AD/SMB post-exploitation swiss-army-knife (cred spraying, exec, loot)", "https://github.com/Porchetta-Industries/CrackMapExec"),
        ("PsExec", "remote process execution over SMB/admin shares", ""),
        ("Coercer", "forces Windows hosts to authenticate to an attacker host (MS-RPC coerce)", "https://github.com/p0dalirius/Coercer"),
        ("Responder", "LLMNR/NBT-NS/mDNS poisoner for credential capture", "https://github.com/lgandx/Responder"),
    ],
    "Collection": [
        ("BloodHound", "AD attack-path graph analysis (Cypher-backed)", "https://github.com/BloodHoundAD/BloodHound"),
        ("Snaffler", "finds sensitive files/strings across AD file shares", "https://github.com/SnaffCon/Snaffler"),
        ("linWinPwn", "bash wrapper chaining impacket/BloodHound/CrackMapExec/ldapdomaindump/lsassy/certipy", "https://github.com/lefayjey/linWinPwn"),
    ],
    "Command and Control": [
        ("Havoc", "modern modular C2 framework", "https://github.com/HavocFramework/Havoc"),
        ("Covenant", ".NET C2 framework", "https://github.com/cobbr/Covenant"),
        ("Merlin", "cross-platform Go C2 framework", "https://github.com/Ne0nd0g/merlin"),
        ("Metasploit", "exploitation/post-exploitation framework", "https://github.com/rapid7/metasploit-framework"),
        ("Pupy", "cross-platform Python C2 RAT", "https://github.com/n1nj4sec/pupy"),
        ("NimPlant", "lightweight Nim C2 implant", "https://github.com/chvancooten/NimPlant"),
        ("Hoaxshell", "Python-based Windows HTTP(S) reverse-shell handler", "https://github.com/t3l3machus/hoaxshell"),
    ],
    "Exfiltration": [
        ("Dnscat2", "DNS-tunneled C2/exfil channel", "https://github.com/iagox86/dnscat2"),
        ("Cloakify", "exfil data disguised as benign text (no crypto, pure encoding)", "https://github.com/TryCatchHCF/Cloakify"),
        ("PyExfil", "Python exfiltration technique library (covert channels)", "https://github.com/ytisf/PyExfil"),
    ],
    "Resource Development": [
        ("msfvenom", "Metasploit payload generator/encoder", ""),
        ("Shellter", "dynamic PE infector for AV/EDR evasion", "https://www.shellterproject.com/"),
        ("Freeze", "payload creation toolkit bypassing EDR hooks", "https://github.com/Tylous/Freeze"),
    ],
    "Defense Evasion": [
        ("Invoke-Obfuscation", "PowerShell obfuscation framework", "https://github.com/danielbohannon/Invoke-Obfuscation"),
        ("Veil", "payload generator for AV evasion", "https://github.com/Veil-Framework/Veil"),
        ("ScareCrow", "EDR-evasive payload loader generator", "https://github.com/optiv/ScareCrow"),
    ],
    "Impact": [
        ("SlowLoris", "low-bandwidth HTTP DoS via held-open connections", ""),
    ],
}


def available_categories() -> list[str]:
    return list(_CATALOG)


def build_index() -> dict:
    items = []
    for cat, tools in _CATALOG.items():
        for name, note, link in tools:
            items.append({"category": cat, "name": name, "note": note, "link": link})
    return {
        "source": "github.com/A-poc/RedTeam-Tools (curated link list, read 2026-11-22)",
        "total_items": len(items),
        "categories": {cat: len(tools) for cat, tools in _CATALOG.items()},
        "items": items,
    }


def write_index(index: dict, out: Path = DEFAULT_OUT) -> Path:
    out = out.expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    path = out / "index.json"
    path.write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return path


def build_summary_doc(index: dict) -> str:
    """Short markdown overview for the RAG store, so consult_knowledge can
    answer 'what tools exist for X' without needing the structured tool."""
    lines = ["# RedTeam-Tools catalog - by category",
             f"\n_source: {index['source']}. {index['total_items']} tools across "
             f"{len(index['categories'])} categories. Use redteam_tool(category_or_name) "
             f"for live structured lookup._\n"]
    by_cat: dict[str, list[dict]] = {}
    for it in index["items"]:
        by_cat.setdefault(it["category"], []).append(it)
    for cat, tools in by_cat.items():
        lines.append(f"\n## {cat}")
        for t in tools:
            lines.append(f"- **{t['name']}**: {t['note']}" + (f" ({t['link']})" if t["link"] else ""))
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the RedTeam-Tools structured index")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--ingest", action="store_true", help="Also embed a summary doc into the vector store")
    args = ap.parse_args()

    index = build_index()
    path = write_index(index, args.out)
    print(f"built index: {index['total_items']} tools across {len(index['categories'])} categories -> {path}")

    if args.ingest:
        from c0mr4de.memory.ingest import ingest_directory
        from c0mr4de.memory.vectorstore import VectorStore

        summary_dir = args.out / "_summary"
        summary_dir.mkdir(parents=True, exist_ok=True)
        (summary_dir / "redteam-tools-summary.md").write_text(build_summary_doc(index), encoding="utf-8")
        store = VectorStore()
        n = ingest_directory(store, summary_dir, "source:redteam-tools")
        print(f"ingested {n} chunks; store now holds {store.count()} total")
    else:
        print("ready for redteam_tool()/redteam_categories() tools. Add --ingest to also embed into consult_knowledge.")


if __name__ == "__main__":
    main()
