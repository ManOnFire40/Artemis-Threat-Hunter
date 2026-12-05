// Artemis curated YARA: tunnelling, remote access, exfiltration and injection tooling
// (T1572, T1219, T1567.002, T1055). Strings and patterns only.

rule Artemis_Chisel_Tunnel_Binary
{
    meta:
        author = "Artemis"
        description = "Go executable built from the chisel tunnelling package (client, server and tunnel packages)"
        mitre_attack = "T1572"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1572/"
    strings:
        $p1 = "github.com/jpillora/chisel/client" ascii
        $p2 = "github.com/jpillora/chisel/server" ascii
        $p3 = "github.com/jpillora/chisel/share/tunnel" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize > 3MB and filesize < 40MB and 2 of ($p*)
}

rule Artemis_Ngrok_Agent_Binary
{
    meta:
        author = "Artemis"
        description = "Executable that embeds the ngrok agent or SDK. Sanctioned use exists, so hunt for it on servers and in unexpected paths"
        mitre_attack = "T1572"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1572/"
    strings:
        $d1 = "tunnel.ngrok.com" ascii wide
        $d2 = "ngrok.yml" ascii wide
        $d3 = "authtoken" ascii
        $d4 = "golang.ngrok.com/ngrok" ascii
        $d5 = "inconshreveable/ngrok" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize > 3MB and filesize < 80MB and
        ($d4 or $d5 or ($d1 and $d2 and $d3))
}

rule Artemis_RMM_Vendor_Binary
{
    meta:
        author = "Artemis"
        description = "Executable carrying the vendor name or component name of a common remote access tool (AnyDesk, Atera, ScreenConnect, Splashtop, TeamViewer). Finds the tool, not misuse: compare against your approved list"
        mitre_attack = "T1219"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1219/"
    strings:
        $v1 = "AnyDesk Software GmbH" ascii wide
        $v2 = "Atera Networks Ltd" ascii wide
        $v3 = "ScreenConnect.ClientService" ascii wide
        $v4 = "Splashtop Inc." ascii wide
        $v5 = "TeamViewer Germany GmbH" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 80MB and 1 of ($v*)
}

rule Artemis_RMM_Silent_Install_Script
{
    meta:
        author = "Artemis"
        description = "Script or notes that silently install a remote access tool: AnyDesk --install with --silent, or msiexec quiet installs of ScreenConnect, Atera or Splashtop packages"
        mitre_attack = "T1219"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1219/"
    strings:
        $any = /AnyDesk(\.exe)?["']?\s+--install[^\r\n]{0,200}--silent/ nocase
        $msi = /msiexec[^\r\n]{0,40}\/i[^\r\n]{0,160}(ScreenConnect|AteraAgent|Splashtop)[^\r\n]{0,200}\/(q|quiet|qn)/ nocase
    condition:
        filesize < 500KB and uint16(0) != 0x5A4D and any of them
}

rule Artemis_Rclone_Config_Cloud_Remote
{
    meta:
        author = "Artemis"
        description = "rclone.conf with a cloud storage remote (mega, drive, dropbox, onedrive, s3, b2, pcloud, sftp, webdav, box) and stored credentials, or an encrypted rclone configuration header"
        mitre_attack = "T1567.002"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1567/002/"
    strings:
        $enchdr = "# Encrypted rclone configuration File" ascii
        $encrypted = "RCLONE_ENCRYPT_V0:" ascii
        $remote = /\[[A-Za-z0-9_.-]{1,40}\]\r?\ntype\s*=\s*(mega|drive|dropbox|onedrive|s3|b2|pcloud|sftp|webdav|box)\r?\n/
        $cred = /\n(pass|token|access_key_id|secret_access_key|client_secret|key_file)\s*=\s*[^\r\n]{4,}/
    condition:
        filesize < 64KB and (($encrypted in (0..128) and $enchdr in (0..64)) or $encrypted at 0 or ($remote and $cred))
}

rule Artemis_Rclone_Binary_Cloud_Backends
{
    meta:
        author = "Artemis"
        description = "Go executable built from rclone with several cloud backends, which also finds renamed copies. Sanctioned backup use exists"
        mitre_attack = "T1567.002"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1567/002/"
    strings:
        $b1 = "github.com/rclone/rclone/backend/mega" ascii
        $b2 = "github.com/rclone/rclone/backend/drive" ascii
        $b3 = "github.com/rclone/rclone/backend/s3" ascii
        $b4 = "github.com/rclone/rclone/backend/dropbox" ascii
        $ops = "github.com/rclone/rclone/fs/operations" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize > 10MB and filesize < 150MB and
        $ops and 3 of ($b*)
}

rule Artemis_PE_Process_Injection_API_Set
{
    meta:
        author = "Artemis"
        description = "Small PE importing a classic remote injection set (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread) or a process hollowing set (NtUnmapViewOfSection, SetThreadContext, ResumeThread, WriteProcessMemory). Debuggers and security products match too, so review the signer"
        mitre_attack = "T1055"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1055/"
    strings:
        $c1 = "VirtualAllocEx" ascii
        $c2 = "WriteProcessMemory" ascii
        $c3 = "CreateRemoteThread" ascii
        $h1 = "NtUnmapViewOfSection" ascii
        $h2 = "SetThreadContext" ascii
        $h3 = "ResumeThread" ascii
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and filesize < 300KB and
        (($c1 and $c2 and $c3) or ($h1 and $h2 and $h3 and $c2))
}
