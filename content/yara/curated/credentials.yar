// Artemis curated YARA: credential access (T1003.001, T1003.003, T1558.003, T1550.002). Strings and patterns only.

rule Artemis_Lsass_Minidump_File
{
    meta:
        author = "Artemis"
        description = "Minidump file (MDMP header) whose module list names lsass.exe and credential provider DLLs: a dumped LSASS process"
        mitre_attack = "T1003.001"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1003/001/"
    strings:
        $lsass = "lsass.exe" wide nocase
        $mod1 = "lsasrv.dll" wide nocase
        $mod2 = "msv1_0.dll" wide nocase
        $mod3 = "wdigest.dll" wide nocase
        $mod4 = "kerberos.dll" wide nocase
    condition:
        uint32(0) == 0x504D444D and filesize > 1MB and filesize < 1024MB and $lsass and 2 of ($mod*)
}

rule Artemis_Mimikatz_Command_Strings
{
    meta:
        author = "Artemis"
        description = "Mimikatz binary, script wrapper or notes: module::command strings, or the author name together with one command"
        mitre_attack = "T1003.001"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/software/S0002/"
    strings:
        $cmd1 = "sekurlsa::logonpasswords" ascii wide nocase
        $cmd2 = "sekurlsa::pth" ascii wide nocase
        $cmd3 = "lsadump::sam" ascii wide nocase
        $cmd4 = "lsadump::dcsync" ascii wide nocase
        $cmd5 = "kerberos::golden" ascii wide nocase
        $cmd6 = "kerberos::ptt" ascii wide nocase
        $cmd7 = "privilege::debug" ascii wide nocase
        $cmd8 = "token::elevate" ascii wide nocase
        $id1 = "gentilkiwi" ascii wide nocase
        $id2 = "Benjamin DELPY" ascii wide nocase
    condition:
        filesize < 20MB and (3 of ($cmd*) or (1 of ($id*) and 1 of ($cmd*)))
}

rule Artemis_Rubeus_Kerberos_Tool
{
    meta:
        author = "Artemis"
        description = "Rubeus .NET assembly: its namespaces plus an action banner, or several action banners. Covers Kerberoasting and pass-the-ticket or overpass-the-hash use"
        mitre_attack = "T1558.003, T1550.002"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/software/S1071/"
    strings:
        $ns1 = "Rubeus.Commands" ascii
        $ns2 = "Rubeus.lib" ascii
        $ns3 = "Rubeus.Domain" ascii
        $act1 = "Action: Ask TGT" ascii wide
        $act2 = "Action: Kerberoasting" ascii wide
        $act3 = "Action: S4U" ascii wide
        $act4 = "Action: Import Ticket" ascii wide
        $act5 = "Action: AS-REP roasting" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and ((1 of ($ns*) and 1 of ($act*)) or 3 of ($act*))
}

rule Artemis_NTDS_Dit_Database
{
    meta:
        author = "Artemis"
        description = "Active Directory database: ESE signature at offset 4 and the NTDS table names. Seen in ntdsutil IFM and volume shadow copy theft"
        mitre_attack = "T1003.003"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1003/003/"
    strings:
        $t1 = "datatable" ascii
        $t2 = "link_table" ascii
        $t3 = "sd_table" ascii
        $t4 = "hiddentable" ascii
    condition:
        uint32(4) == 0x89ABCDEF and filesize > 1MB and all of ($t*)
}

rule Artemis_Ntdsutil_IFM_Script
{
    meta:
        author = "Artemis"
        description = "Script or notes that run ntdsutil to create an install-from-media copy of the AD database"
        mitre_attack = "T1003.003"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1003/003/"
    strings:
        $nt = "ntdsutil" ascii wide nocase
        $act1 = "ac i ntds" ascii wide nocase
        $act2 = "activate instance ntds" ascii wide nocase
        $ifm = "ifm" ascii wide nocase
        $create1 = "create full" ascii wide nocase
        $create2 = "create sysvol full" ascii wide nocase
    condition:
        filesize < 200KB and uint16(0) != 0x5A4D and $nt and 1 of ($act*) and $ifm and 1 of ($create*)
}
