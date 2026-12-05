import "pe"
import "math"
global private rule OnlyPE { condition: uint16(0) == 0x5A4D and filesize < 5MB }
rule entropy { condition: true }
rule A { meta: score = -10 strings: $a = "evil" condition: $a and math.entropy(0, filesize) > 7 }
rule B { strings: $a = "x" condition: $a and pe.number_of_sections > 2 }
rule Outside { strings: $a = "x" condition: $a and Defined_Elsewhere }
rule Outside_Set { condition: any of (Nope_*) }
