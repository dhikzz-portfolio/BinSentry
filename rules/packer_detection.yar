rule Packer_Indicators {
    meta:
        description = "Detects common packer markers"
        severity = "MEDIUM"
    strings:
        $upx = "UPX!" ascii
    condition:
        $upx
}
