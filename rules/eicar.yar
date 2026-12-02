rule EICAR_Test_File {
    meta:
        description = "Standard harmless antivirus test string"
        severity = "HIGH"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii nocase
    condition:
        $eicar
}
