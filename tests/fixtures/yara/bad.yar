include "other.yar"
rule Broken_Undefined
{
    strings:
        $a = "a"
    condition:
        $a and $zzz
}
rule Bad_Hex
{
    strings:
        $a = { 4D 5 }
    condition:
        $a
}
rule Never_Closed
{
    strings:
        $a = "a"
    condition:
        $a
