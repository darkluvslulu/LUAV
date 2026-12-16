// Reviewed LUAV fixture rules. These match only harmless, LUAV-specific marker strings used by the Foundry regression
// fixtures and tests. They are not malware signatures and must never be presented as real-world detection.
rule luav_fixture_marker
{
    meta:
        description = "LUAV regression fixture marker (harmless)."
        verdict = "suspicious"
        severity = "low"
        confidence = "0.6"
        category = "test-fixture"
    strings:
        $marker = "LUAV-FIXTURE-YARA-MATCH-7f3c9a"
    condition:
        $marker
}
