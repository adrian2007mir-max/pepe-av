/*
  Reglas propias de Pepe AV (se pueden cambiar o ampliar libremente).

  Los patrones van en hexadecimal a propósito: así este archivo no contiene las cadenas en texto
  plano y los antivirus (incluido Windows Defender) no lo confunden con malware.

  Convención de metadatos:
    severity    = "bajo" | "medio" | "alto"
    family      = nombre de la familia -> marca la regla como malware CONOCIDO (hallazgo yara_familia)
    description = texto corto en español
*/

rule EICAR_Test_File
{
    meta:
        severity = "alto"
        family = "EICAR-Test-File"
        description = "Archivo de prueba estándar de antivirus EICAR (inofensivo)"
    strings:
        // El texto EICAR se parte en dos mitades para que este archivo no sea el propio EICAR.
        $p1 = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 }
        $p2 = { 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        filesize < 1KB and $p1 at 0 and $p2
}

rule Mimikatz_Strings
{
    meta:
        severity = "alto"
        family = "Mimikatz"
        description = "Cadenas características de Mimikatz (robo de credenciales de Windows)"
    strings:
        $a1 = { 73 65 6B 75 72 6C 73 61 3A 3A 6C 6F 67 6F 6E 70 61 73 73 77 6F 72 64 73 }
        $a2 = { 73 00 65 00 6B 00 75 00 72 00 6C 00 73 00 61 00 3A 00 3A 00 6C 00 6F 00 67 00 6F 00 6E 00 70 00 61 00 73 00 73 00 77 00 6F 00 72 00 64 00 73 00 }
        $b1 = { 67 65 6E 74 69 6C 6B 69 77 69 }
        $b2 = { 67 00 65 00 6E 00 74 00 69 00 6C 00 6B 00 69 00 77 00 69 00 }
        $c1 = { 6B 65 72 62 65 72 6F 73 3A 3A 67 6F 6C 64 65 6E }
        $c2 = { 6B 00 65 00 72 00 62 00 65 00 72 00 6F 00 73 00 3A 00 3A 00 67 00 6F 00 6C 00 64 00 65 00 6E 00 }
    condition:
        2 of ($a*, $b*, $c*) and (any of ($a*) or any of ($c*))
}

rule Php_Webshell_Eval_Decode
{
    meta:
        severity = "medio"
        description = "Código PHP que decodifica y ejecuta texto (patrón típico de webshell)"
    strings:
        $php = { 3C 3F 70 68 70 }
        $e1 = { 65 76 61 6C 28 62 61 73 65 36 34 5F 64 65 63 6F 64 65 28 }
        $e2 = { 65 76 61 6C 28 67 7A 69 6E 66 6C 61 74 65 28 62 61 73 65 36 34 5F 64 65 63 6F 64 65 28 }
        $e3 = { 65 76 61 6C 28 73 74 72 5F 72 6F 74 31 33 28 }
    condition:
        $php and any of ($e*)
}

rule Ransom_Note_Generic
{
    meta:
        severity = "medio"
        description = "Texto típico de una nota de rescate de ransomware"
    strings:
        $a1 = "your files have been encrypted" nocase
        $a2 = "all your files are encrypted" nocase
        $a3 = "your files are encrypted" nocase
        $b1 = "bitcoin" nocase
        $b2 = "decrypt" nocase
    condition:
        filesize < 200KB and any of ($a*) and all of ($b*)
}
