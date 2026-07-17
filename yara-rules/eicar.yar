rule TestEicarRule {
    meta:
        description = "Matches standard EICAR test string"
        severity = "critical"
        is_test = true
    strings:
        $eicar = "EICAR"
    condition:
        $eicar
}
