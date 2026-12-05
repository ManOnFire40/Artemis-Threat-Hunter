// Artemis curated YARA: shortcuts, persistence, obfuscation, ingress and staging
// (T1547.009, T1546.010, T1027.010, T1105, T1197, T1560.001). Strings and patterns only.

rule Artemis_LNK_Launches_Script_Interpreter
{
    meta:
        author = "Artemis"
        description = "Windows shortcut (.lnk header) whose target is powershell or cmd and whose arguments carry hidden-window, encoded or download keywords"
        mitre_attack = "T1547.009"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1547/009/"
    strings:
        $tgt1 = "powershell.exe" ascii wide nocase
        $tgt2 = "cmd.exe" ascii wide nocase
        $arg1 = "-enc" wide nocase
        $arg2 = "-w hidden" wide nocase
        $arg3 = "-windowstyle hidden" wide nocase
        $arg4 = "-nop" wide nocase
        $arg5 = "downloadstring" wide nocase
        $arg6 = "frombase64string" wide nocase
        $arg7 = "/c start" wide nocase
    condition:
        uint32be(0) == 0x4C000000 and uint32be(4) == 0x01140200 and filesize < 1MB and
        1 of ($tgt*) and 2 of ($arg*)
}

rule Artemis_AppInit_DLL_Self_Installing_Payload
{
    meta:
        author = "Artemis"
        description = "LOW CONFIDENCE. Small PE that names the AppInit_DLLs and LoadAppInit_DLLs values and imports a registry write, the trait of a self-installing AppInit payload. Legitimate installers and hardening tools also match, so use it to prioritise triage, not to alert"
        mitre_attack = "T1546.010"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1546/010/"
        confidence = "low"
    strings:
        $v1 = "AppInit_DLLs" ascii wide nocase
        $v2 = "LoadAppInit_DLLs" ascii wide nocase
        $key = "Microsoft\\Windows NT\\CurrentVersion\\Windows" ascii wide nocase
        $api = "RegSetValueEx" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 500KB and $v1 and $v2 and $key and $api
}

rule Artemis_Script_Heavy_CharCode_Obfuscation
{
    meta:
        author = "Artemis"
        description = "Script that builds its text from dozens of character codes (VBScript Chr, PowerShell [char] or JavaScript fromCharCode). Some legitimate generators do this, so confirm with the decoded content"
        mitre_attack = "T1027.010"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1027/010/"
    strings:
        $vb = /Chr[W]?\s*\(\s*[0-9]{2,3}\s*\)/ nocase
        $ps = /\[char\]\s*\(?\s*(0x[0-9a-f]{2}|[0-9]{2,3})\s*\)?/ nocase
        $js = /fromCharCode\s*\(\s*([0-9]{2,3}\s*,\s*){12,}/ nocase
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and (#vb > 40 or #ps > 40 or $js)
}

rule Artemis_Script_Certutil_Bitsadmin_Download_Cradle
{
    meta:
        author = "Artemis"
        description = "Script or notes with a certutil -urlcache or -verifyctl download, or a bitsadmin /transfer from an http(s) URL. Administrators use bitsadmin too, so check the URL and the destination"
        mitre_attack = "T1105"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1105/"
    strings:
        $cu1 = /certutil(\.exe)?["']?\s[^\r\n]{0,60}(-|\/)urlcache[^\r\n]{0,80}https?:\/\//  nocase
        $cu2 = /certutil(\.exe)?["']?\s[^\r\n]{0,60}(-|\/)verifyctl[^\r\n]{0,80}https?:\/\//  nocase
        $bits = /bitsadmin(\.exe)?["']?\s[^\r\n]{0,40}(\/|-)transfer\s[^\r\n]{0,160}https?:\/\// nocase
    condition:
        filesize < 1MB and uint16(0) != 0x5A4D and any of them
}

rule Artemis_Script_BITS_Job_Persistence
{
    meta:
        author = "Artemis"
        description = "Script that creates a BITS job, adds a file and sets it to resume or to run a command on completion (SetNotifyCmdLine)"
        mitre_attack = "T1197"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1197/"
    strings:
        $create = /bitsadmin(\.exe)?["']?\s+(\/|-)create/ nocase
        $addfile = /(\/|-)addfile\s/ nocase
        $notify = "SetNotifyCmdLine" ascii nocase
        $resume = /(\/|-)resume\s/ nocase
    condition:
        filesize < 500KB and uint16(0) != 0x5A4D and $create and $addfile and ($notify or $resume)
}

rule Artemis_Script_Archive_To_Staging_Path
{
    meta:
        author = "Artemis"
        description = "Script or notes that run 7-Zip, WinRAR or rar to write an archive into a common staging folder (ProgramData, Users\\Public, Windows\\Temp, PerfLogs)"
        mitre_attack = "T1560.001"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1560/001/"
    strings:
        $arch = /\b(7za?|rar|winrar)(\.exe)?["']?\s+a\s/ nocase
        $stage = /\\(ProgramData|Users\\Public|Windows\\Temp|PerfLogs)\\[^\r\n"']{0,80}\.(7z|rar|zip)/ nocase
    condition:
        filesize < 500KB and uint16(0) != 0x5A4D and $arch and $stage
}
