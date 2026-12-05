// Artemis curated YARA: ransom notes (T1486). Strings and patterns only.

rule Artemis_Ransom_Note_Text
{
    meta:
        author = "Artemis"
        description = "Plain-text ransom note: an encryption claim plus payment or contact instructions (Tor, bitcoin, decryptor). Security awareness text can match, so check the file name and location"
        mitre_attack = "T1486"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1486/"
    strings:
        $enc1 = "your files have been encrypted" ascii wide nocase
        $enc2 = "your files are encrypted" ascii wide nocase
        $enc3 = "all your files" ascii wide nocase
        $enc4 = "your network has been breached" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = ".onion" ascii wide nocase
        $pay3 = "tor browser" ascii wide nocase
        $pay4 = "decryptor" ascii wide nocase
        $pay5 = "decryption key" ascii wide nocase
    condition:
        filesize < 50KB and 1 of ($enc*) and 2 of ($pay*)
}
