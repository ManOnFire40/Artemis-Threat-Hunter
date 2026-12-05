// header comment: rule fake_from_comment { condition: true }
import "pe"
import "math"

/* block comment with rule another_fake { and unbalanced } braces { */
rule Needs_PE : tag_one T1059_001
{
    meta:
        description = "uses pe module; string says rule { not_a_rule }"
        author = "Tester"
        mitre_attack = "T1003.001"
    strings:
        $a = "rule evil {"
        $b = { 4D 5A ?? ?? [2-4] ( 90 | CC ) 00 }
        $c = /ab}c\/d[{]/ nocase
    condition:
        pe.is_pe and any of ($a, $b, $c)
}

private rule Helper
{
    strings:
        $h = "helper" // trailing } brace comment
    condition:
        $h
}

global rule Uses_Helper
{
    meta:
        reference = "https://example.test/x"
    strings:
        $u = "mimikatz"
    condition:
        Helper and $u and filesize < 1MB
}
