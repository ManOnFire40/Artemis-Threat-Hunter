rule MAL_Win_Mimikatz_Dump { strings: $a = "sekurlsa" condition: $a }
rule Totally_Generic_Thing { strings: $a = "zzz" condition: $a }
rule Parented { meta: attack = "T1059.099" strings: $a = "p" condition: $a }
