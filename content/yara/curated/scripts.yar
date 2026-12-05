// Artemis curated YARA: script and document based execution (T1059.001, T1218.005, T1059.005, T1204.002,
// T1218.010, T1220, T1127.001). Strings and patterns only.

rule Artemis_PowerShell_EncodedCommand_Script
{
    meta:
        author = "Artemis"
        description = "Script or batch file that launches powershell with a long base64 -EncodedCommand and a stealth option"
        mitre_attack = "T1059.001"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc = /-e(nc|ncodedcommand|c)?\s+["']?[A-Za-z0-9+\/]{80,}/ ascii wide nocase
        $opt1 = "-nop" ascii wide nocase
        $opt2 = "-w hidden" ascii wide nocase
        $opt3 = "-windowstyle hidden" ascii wide nocase
        $opt4 = "-ep bypass" ascii wide nocase
        $opt5 = "-executionpolicy bypass" ascii wide nocase
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and $ps and $enc and 1 of ($opt*)
}

rule Artemis_HTA_ActiveX_Shell
{
    meta:
        author = "Artemis"
        description = "HTML application that creates WScript.Shell and runs a command"
        mitre_attack = "T1218.005"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1218/005/"
    strings:
        $hta = "<hta:application" ascii nocase
        $sh1 = /ActiveXObject\s*\(\s*["']WScript\.Shell["']\s*\)/ nocase
        $sh2 = /CreateObject\s*\(\s*"WScript\.Shell"\s*\)/ nocase
        $run = /\.(Run|Exec)\s*[("]/ nocase
    condition:
        filesize < 500KB and $hta and 1 of ($sh*) and $run
}

rule Artemis_VBS_Downloader_Dropper
{
    meta:
        author = "Artemis"
        description = "VBScript that downloads with an HTTP COM object, writes the body with ADODB.Stream and runs it"
        mitre_attack = "T1059.005"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1059/005/"
    strings:
        $http = /CreateObject\s*\(\s*"(MSXML2\.(Server)?XMLHTTP(\.[0-9]\.[0-9])?|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest\.5\.1)"\s*\)/ nocase
        $stream = /CreateObject\s*\(\s*"ADODB\.Stream"\s*\)/ nocase
        $save = ".SaveToFile" ascii nocase
        $wsh = "WScript.Shell" ascii nocase
        $run = /\.(Run|Exec|ShellExecute)\s*\(?/ nocase
    condition:
        filesize < 500KB and uint16(0) != 0x5A4D and all of them
}

rule Artemis_Office_OLE_Macro_AutoExec_Shell
{
    meta:
        author = "Artemis"
        description = "OLE Office file (.doc, .xls) with a VBA project, an auto-execute entry point and a shell, download or WMI keyword. OOXML (.docm, .xlsm) keeps the project compressed inside a zip, so scan the extracted vbaProject.bin instead. Medium confidence"
        mitre_attack = "T1204.002"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
    strings:
        $vba = "_VBA_PROJECT" wide
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "Auto_Open" ascii nocase
        $auto3 = "Document_Open" ascii nocase
        $auto4 = "Workbook_Open" ascii nocase
        $exec1 = "Wscript.Shell" ascii nocase
        $exec2 = "powershell" ascii wide nocase
        $exec3 = "cmd /c" ascii nocase
        $exec4 = "URLDownloadToFile" ascii nocase
        $exec5 = "Win32_Process" ascii nocase
    condition:
        uint32be(0) == 0xD0CF11E0 and filesize < 10MB and $vba and 1 of ($auto*) and 1 of ($exec*)
}

rule Artemis_VBA_Source_AutoExec_Shell
{
    meta:
        author = "Artemis"
        description = "Extracted VBA source (olevba output, .bas, .vba or a decompressed module) with an auto-execute Sub that starts a shell, PowerShell or a download"
        mitre_attack = "T1204.002"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
    strings:
        $auto = /\bSub\s+(AutoOpen|Auto_Open|Document_Open|Workbook_Open)\s*\(\s*\)/ nocase
        $exec1 = "WScript.Shell" ascii nocase
        $exec2 = "powershell" ascii nocase
        $exec3 = "cmd.exe" ascii nocase
        $exec4 = "URLDownloadToFile" ascii nocase
        $exec5 = "Win32_Process" ascii nocase
    condition:
        filesize < 1MB and uint16(0) != 0x5A4D and $auto and 1 of ($exec*)
}

rule Artemis_Scriptlet_SCT_ActiveX_Shell
{
    meta:
        author = "Artemis"
        description = "Windows Script Component (.sct) that registers a class and runs a command through WScript.Shell; the payload of regsvr32 scrobj.dll proxy execution"
        mitre_attack = "T1218.010"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1218/010/"
    strings:
        $sc = "<scriptlet" ascii nocase
        $reg = "<registration" ascii nocase
        $lang = /<script\s+language\s*=\s*["']?(jscript|vbscript)/ nocase
        $sh1 = /ActiveXObject\s*\(\s*["']WScript\.Shell["']\s*\)/ nocase
        $sh2 = /CreateObject\s*\(\s*"WScript\.Shell"\s*\)/ nocase
        $run = /\.(Run|Exec)\s*[("]/ nocase
    condition:
        filesize < 500KB and $sc and $reg and $lang and 1 of ($sh*) and $run
}

rule Artemis_XSL_Msxsl_Script_Shell
{
    meta:
        author = "Artemis"
        description = "XSL stylesheet with an msxsl:script block that creates an ActiveX shell object; the payload of wmic /format and msxsl.exe execution"
        mitre_attack = "T1220"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1220/"
    strings:
        $ss1 = "<xsl:stylesheet" ascii nocase
        $ss2 = "<xsl:transform" ascii nocase
        $ns = "urn:schemas-microsoft-com:xslt" ascii nocase
        $sc = /<msxsl:script[^>]{0,80}language\s*=\s*["']?(jscript|vbscript|javascript)/ nocase
        $ax = "ActiveXObject" ascii nocase
        $co = "CreateObject" ascii nocase
        $sh1 = "WScript.Shell" ascii nocase
        $sh2 = "Shell.Application" ascii nocase
    condition:
        filesize < 500KB and 1 of ($ss*) and $ns and $sc and 1 of ($ax, $co) and 1 of ($sh*)
}

rule Artemis_MSBuild_Inline_Task_Payload
{
    meta:
        author = "Artemis"
        description = "MSBuild project with an inline code task that also uses memory-injection or assembly-loading APIs, the shape of MSBuild proxy execution payloads"
        mitre_attack = "T1127.001"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1127/001/"
    strings:
        $proj = "<Project" ascii nocase
        $ut = "<UsingTask" ascii nocase
        $tf = /TaskFactory\s*=\s*"(Roslyn)?CodeTaskFactory"/ nocase
        $api1 = "VirtualAlloc" ascii
        $api2 = "CreateThread" ascii
        $api3 = "Marshal.Copy" ascii
        $api4 = "Assembly.Load" ascii
        $api5 = "FromBase64String" ascii
        $api6 = "System.Diagnostics.Process" ascii
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and $proj and $ut and $tf and 2 of ($api*)
}
