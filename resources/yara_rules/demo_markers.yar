/*
 * MeowSec demonstration rules - content markers.
 *
 * Harmless markers that are used by the automated tests. They describe
 * structure, they do not describe attacks.
 */

rule MeowSec_Demo_Text_Marker
{
    meta:
        author = "MeowSec"
        description = "File contains the MeowSec test marker"
        severity = "info"
    strings:
        $marker = "MEOWSEC_TEST_MARKER"
    condition:
        $marker
}

rule MeowSec_Demo_Wide_Marker
{
    meta:
        author = "MeowSec"
        description = "File contains the MeowSec wide test marker"
        severity = "info"
    strings:
        $wide = "MEOWSEC_WIDE_MARKER" wide
    condition:
        $wide
}

rule MeowSec_Demo_Powershell_Encoded_Command
{
    meta:
        author = "MeowSec"
        description = "PowerShell invocation with an encoded command (verification required)"
        severity = "medium"
    strings:
        $enc1 = "powershell" nocase
        $enc2 = "-enc" nocase
        $enc3 = "-EncodedCommand" nocase
    condition:
        $enc1 and ($enc2 or $enc3)
}
