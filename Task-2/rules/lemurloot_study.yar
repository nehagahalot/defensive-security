
rule Draft_LEMURLOOT_Webshell_Study
{
    meta:
        description = "Study rule: flags small ASP.NET files with LEMURLOOT-style strings"
        author = "Neha"
        reference = "CISA/FBI AA23_158A"
        status = "draft, tested only on harmless dummy files"

    strings:
        $head = "<%@ Page"
        $h1 = "X-siLock-Comment"
        $h2 = "X-siLock-Step"
        $acct = "Health Check Service"

    condition:
        filesize < 15KB and
        $head in (0..50) and
        2 of ($h1, $h2, $acct)
}
