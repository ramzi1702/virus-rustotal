rule TestEicarRule {
    meta:
        description = "Matches standard EICAR test string"
        severity = "critical"
        is_test = true
    strings:
        // The full 68-byte EICAR test string. Per the EICAR spec it starts the file and the
        // file is at most 128 bytes (only trailing whitespace allowed), so a document that
        // merely mentions or quotes EICAR does not match.
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 and filesize <= 128
}
