// Artemis curated YARA: web shells (T1505.003). Strings and patterns only.

rule Artemis_Webshell_ASPX_Command_Exec
{
    meta:
        author = "Artemis"
        description = "ASPX or ASHX page that takes a request parameter and runs a process or loads a decoded assembly"
        mitre_attack = "T1505.003"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
    strings:
        $page1 = "<%@ Page" ascii nocase
        $page2 = "<%@ WebHandler" ascii nocase
        $req1 = "Request.Form[" ascii nocase
        $req2 = "Request.QueryString[" ascii nocase
        $req3 = "Request.Params[" ascii nocase
        $req4 = "Request.Item[" ascii nocase
        $ex1 = "System.Diagnostics.Process" ascii nocase
        $ex2 = "ProcessStartInfo" ascii nocase
        $ex3 = "cmd.exe" ascii nocase
        $ex4 = "Assembly.Load(" ascii nocase
        $ex5 = "FromBase64String(" ascii nocase
    condition:
        filesize < 200KB and 1 of ($page*) and 1 of ($req*) and
        (($ex1 and ($ex2 or $ex3)) or ($ex4 and $ex5))
}

rule Artemis_Webshell_PHP_Eval_Request
{
    meta:
        author = "Artemis"
        description = "PHP file that passes a request variable straight into eval, assert or a command function, optionally through a decoder"
        mitre_attack = "T1505.003"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
    strings:
        $php = "<?php" ascii nocase
        $direct = /(eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[/ nocase
        $decoded = /(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        filesize < 100KB and $php and ($direct or $decoded)
}

rule Artemis_Webshell_JSP_Runtime_Exec
{
    meta:
        author = "Artemis"
        description = "JSP page that executes a command taken from a request parameter or header"
        mitre_attack = "T1505.003"
        license = "DRL 1.1"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
    strings:
        $jsp1 = "<%@ page" ascii nocase
        $jsp2 = "<jsp:" ascii nocase
        $req1 = "request.getParameter(" ascii
        $req2 = "request.getHeader(" ascii
        $ex1 = "Runtime.getRuntime().exec(" ascii
        $ex2 = "new ProcessBuilder(" ascii
    condition:
        filesize < 100KB and 1 of ($jsp*) and 1 of ($req*) and 1 of ($ex*)
}
