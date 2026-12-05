/*
 * YARA Forge style. License: Detection Rule License (DRL) 1.1
 * Contains rule { and } and "quotes" and // slashes
 */
import "pe"
import "math"

rule MAL_Test_Meta : APT T1059_001 {
   meta:
      description = "Detects } { // /* weird \"quoted\" text rule X {"
      author = "Florian"
      id = "11111111-aaaa"
      mitre_att = "T1059.001, T1027"
      attack = "TA0002"
      score = -5
      license = "DRL 1.1"
   strings:
      $h1 = { 4D 5A [2-4] ( 4D | 5A ) ?A ~00 [-] 90 }
      $h2 = { 4D 5A [ 2 - 4 ] 00 }
      $r1 = /https?:\/\/[a-z\/]+\.php/ nocase
      $r2 = /foo[\/]bar/is wide
      $s1 = "abc" base64 xor(0x01-0xff) private
      $s2 = "C:\\Windows\\" ascii wide nocase fullword
      $ = "anon1"
      $ = "anon2"
   condition:
      uint16(0) == 0x5A4D and filesize < 2MB and #h1 > 3 and @h2[1] < 100 and !s1[1] > 2
      and $r1 at 0 and any of ($s*) and all of them and 1 of them
      and pe.imports("kernel32.dll", "VirtualAlloc")
      and for any i in (0..pe.number_of_sections-1) : ( math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) > 7.0 )
      and $r2 and $h2 and pe.sections[0].name matches /\.te\/xt/
}

private rule IsPE { condition: uint16(0) == 0x5A4D }

rule Uses_Private { strings: $a = "x" condition: IsPE and $a }

rule Unref_Underscore { strings: $a = "x" $_b = "y" condition: $a }

rule Wild_Count { strings: $s1 = "a" $s2 = "b" condition: for any of ($s*) : ( $ at 0 ) }

rule Rule_set { condition: any of (Uses_*) }

rule Anon_only { strings: $ = "a" $ = "b" condition: any of them }

rule Last_one { condition: filesize > 10 and Uses_Private }
