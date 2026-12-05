rule Tricky_Rule_One
{
    meta:
        note = "escaped quote \" and rule x { inside"
    strings:
        $s = "}" ascii
        $h = { 41 /* } */ 42 // }
              43 }
    condition:
        #s >= 1 and @s[1] < 100 and !s[1] > 0 and for any i in (1..#s) : ( @s[i] > 0 ) and $h
}

rule Second_Rule
{
    strings:
        $x = "x"
    condition:
        $x
}
