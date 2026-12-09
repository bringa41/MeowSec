/*
 * MeowSec demonstration rules - file structure.
 *
 * These rules are intentionally harmless: they describe file container
 * structures, not malicious behaviour. They exist so that the YARA integration
 * (both the official binary and the built-in engine) can be tested.
 */

rule MeowSec_Demo_PE_Executable
{
    meta:
        author = "MeowSec"
        description = "Windows PE executable (MZ header)"
        severity = "info"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule MeowSec_Demo_Zip_Container
{
    meta:
        author = "MeowSec"
        description = "ZIP container"
        severity = "info"
    strings:
        $pk = { 50 4B 03 04 }
    condition:
        $pk at 0
}

rule MeowSec_Demo_PDF_Document
{
    meta:
        author = "MeowSec"
        description = "PDF document"
        severity = "info"
    strings:
        $pdf = "%PDF-"
    condition:
        $pdf at 0
}

rule MeowSec_Demo_ELF_Executable
{
    meta:
        author = "MeowSec"
        description = "ELF executable"
        severity = "info"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        $elf at 0
}
