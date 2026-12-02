rule Suspicious_Binary_Indicators {
    meta:
        description = "Detects suspicious command and injection strings"
        severity = "HIGH"
    strings:
        $powershell = "powershell" ascii wide nocase
        $inject1 = "VirtualAllocEx" ascii nocase
        $inject2 = "WriteProcessMemory" ascii nocase
        $inject3 = "CreateRemoteThread" ascii nocase
    condition:
        any of them
}
