// Typical traces of attacks. A match is a reason to look closer, not proof.
// Only rules that name a known tool inside a program have high confidence,
// since real-time protection stops and locks away what they find.

private rule Is_Program
{
    condition:
        uint32(0) == 0x464c457f or
        (uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x00004550) or
        uint32(0) == 0xfeedface or uint32(0) == 0xfeedfacf or
        uint32(0) == 0xcefaedfe or uint32(0) == 0xcffaedfe
}

rule Hidden_PowerShell_Download
{
    meta:
        description = "Secretly downloads and runs a program with PowerShell"

    strings:
        $hidden = /-w[a-z]{0,10}\s+(hidden|1)\b/ ascii wide nocase
        $download1 = "DownloadString(" ascii wide nocase
        $download2 = "DownloadFile(" ascii wide nocase
        $download3 = "DownloadData(" ascii wide nocase
        $download4 = "Invoke-WebRequest" ascii wide nocase
        $run1 = "Invoke-Expression" ascii wide nocase
        $run2 = /\bIEX\b/ ascii wide nocase
        $run3 = "Start-Process" ascii wide nocase
        $shell = "powershell" ascii wide nocase

    condition:
        filesize < 1MB and not Is_Program and $shell and $hidden and
        any of ($download*) and any of ($run*)
}

rule Web_Shell_PHP
{
    meta:
        description = "Web page that lets strangers run commands on the server"

    strings:
        $php = "<?" ascii
        $run = /\b(eval|assert|system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*(@?(base64_decode|gzinflate|str_rot13|stripslashes|trim)\s*\(\s*){0,3}@?\$_(GET|POST|REQUEST|COOKIE)\b/ ascii nocase

    condition:
        filesize < 1MB and not Is_Program and $php and $run
}

rule Reverse_Shell_Script
{
    meta:
        description = "Script that gives control of this computer to someone else"

    strings:
        $bash = /\b(ba|z|k|da)?sh\s+-i\s*[0-9]?[>&]{1,2}\s*[0-9]?\s*[>&]*\s*\/dev\/(tcp|udp)\/[^\s]{1,100}/ ascii
        $exec = /exec\s+[0-9]{1,3}<>\s*\/dev\/(tcp|udp)\/[^\s]{1,100}/ ascii
        $python = /socket\.socket\([^\n]{0,300}os\.dup2\([^\n]{0,300}(pty\.spawn|subprocess\.)/ ascii

    condition:
        not Is_Program and (filesize < 2KB or (filesize < 200KB and uint16(0) == 0x2123)) and
        any of them
}

rule Script_Downloader
{
    meta:
        description = "Script that downloads a program and runs it"

    strings:
        $shell = "WScript.Shell" ascii wide nocase
        $stream = "ADODB.Stream" ascii wide nocase
        $http1 = "XMLHTTP" ascii wide nocase
        $http2 = "WinHttp.WinHttpRequest" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
        $run = /\.(Run|Exec|ShellExecute)\b/ ascii wide nocase

    condition:
        filesize < 1MB and not Is_Program and
        $shell and $stream and $save and $run and any of ($http*)
}

rule Shortcut_Runs_Script
{
    meta:
        description = "Shortcut that secretly starts a script"

    strings:
        $tool1 = "powershell" ascii wide nocase
        $tool2 = "mshta" ascii wide nocase
        $tool3 = "wscript" ascii wide nocase
        $tool4 = "cmd.exe" ascii wide nocase
        $trick1 = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40}/ ascii wide nocase
        $trick2 = "http://" ascii wide nocase
        $trick3 = "https://" ascii wide nocase
        $trick4 = "-windowstyle hidden" ascii wide nocase

    condition:
        filesize < 1MB and uint32(0) == 0x0000004c and uint32(4) == 0x00021401 and
        any of ($tool*) and any of ($trick*)
}

rule Crypto_Miner
{
    meta:
        description = "Program that uses this computer to mine cryptocurrency"
        confidence = "high"

    strings:
        $pool1 = "stratum+tcp://" ascii wide
        $pool2 = "stratum+ssl://" ascii wide
        $miner1 = "donate-level" ascii
        $miner2 = "randomx" ascii nocase
        $miner3 = "cryptonight" ascii nocase
        $miner4 = "xmrig" ascii nocase
        $miner5 = "ethash" ascii nocase

    condition:
        Is_Program and any of ($pool*) and 2 of ($miner*)
}

rule Deletes_Backups
{
    meta:
        description = "Deletes backups, as ransomware does before it locks files"

    strings:
        $a = /vssadmin(\.exe)?"?\s+delete\s+shadows/ ascii wide nocase
        $b = /wmic(\.exe)?"?\s+shadowcopy\s+delete/ ascii wide nocase
        $c = /bcdedit(\.exe)?"?\s+\/set\s+(\{default\}\s+)?recoveryenabled\s+no/ ascii wide nocase
        $d = /wbadmin(\.exe)?"?\s+delete\s+(catalog|systemstatebackup)/ ascii wide nocase

    condition:
        filesize < 50MB and 2 of them and (Is_Program or filesize < 100KB)
}

rule Password_Stealer
{
    meta:
        description = "Contains a known tool that steals passwords"
        confidence = "high"

    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "lsadump::sam" ascii wide nocase
        $c = "gentilkiwi" ascii wide nocase
        $d = "kerberos::golden" ascii wide nocase
        $m1 = "sekurlsa" wide
        $m2 = "logonpasswords" wide nocase
        $m3 = "lsadump" wide

    condition:
        Is_Program and (2 of ($a, $b, $c, $d) or ($c and all of ($m*)))
}

rule Remote_Control_Implant
{
    meta:
        description = "Contains a known tool for controlling computers from afar"
        confidence = "high"

    strings:
        $loader = "ReflectiveLoader" ascii
        $a = "metsrv" ascii wide nocase
        $b = "beacon.dll" ascii nocase
        $c = "beacon.x64.dll" ascii nocase

    condition:
        Is_Program and $loader and any of ($a, $b, $c)
}
