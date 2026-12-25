"""Unit tests for the local MITRE ATT&CK catalog and deterministic rule mappings."""

from dataclasses import replace

import pytest

from app.detection import (
    MITRE_ATTACK_DATASET_VERSION,
    MITRE_TECHNIQUE_CATALOG,
    RULE_D001,
    RULE_D002,
    RULE_DB001,
    RULE_DB002,
    RULE_HTK001,
    RULE_MITRE_ASSESSMENTS,
    RULE_S001,
    RULE_S002,
    MitreTechnique,
    RuleMitreAssessment,
    RuleMitreMapping,
    collect_mappings_for_rule_ids,
    get_mitre_technique,
    get_rule_assessment,
    get_rule_ids_for_tactic,
    get_rule_ids_for_technique,
    get_rule_mitre_mappings,
    validate_mitre_registry,
)


def test_mitre_registry_covers_all_detection_rules() -> None:
    expected_rule_ids = {
        RULE_D001.rule_id,
        RULE_D002.rule_id,
        RULE_S001.rule_id,
        RULE_S002.rule_id,
        RULE_DB001.rule_id,
        RULE_DB002.rule_id,
        RULE_HTK001.rule_id,
        "D003", "D004", "D005", "D006", "D007", "D008", "D009", "D010",
        "S003", "S004", "S005",
        "DB003", "DB004", "DB005",
    }
    assert set(RULE_MITRE_ASSESSMENTS.keys()) == expected_rule_ids
    assert MITRE_ATTACK_DATASET_VERSION
    validate_mitre_registry()


def test_mitre_technique_catalog_official_metadata() -> None:
    assert set(MITRE_TECHNIQUE_CATALOG.keys()) == {
        "T1595.003",
        "T1595",
        "T1110",
        "T1059.004",
        "T1190",
        "T1548",
        "T1082",
    }

    t1595 = get_mitre_technique("T1595.003")
    assert t1595 is not None
    assert t1595.name == "Active Scanning: Wordlist Scanning"
    assert t1595.tactic_id == "TA0043"
    assert t1595.tactic == "Reconnaissance"
    assert t1595.parent_technique_id == "T1595"
    assert t1595.reference_url.startswith("https://attack.mitre.org/")

    t1110 = get_mitre_technique("t1110")
    assert t1110 is not None
    assert t1110.technique_id == "T1110"
    assert t1110.name == "Brute Force"
    assert t1110.tactic_id == "TA0006"
    assert t1110.tactic == "Credential Access"
    assert t1110.reference_url.startswith("https://attack.mitre.org/")

    t1059 = get_mitre_technique(" T1059.004 ")
    assert t1059 is not None
    assert t1059.name == "Command and Scripting Interpreter: Unix Shell"
    assert t1059.tactic_id == "TA0002"
    assert t1059.tactic == "Execution"
    assert t1059.parent_technique_id == "T1059"
    assert t1059.reference_url.startswith("https://attack.mitre.org/")

    assert get_mitre_technique("T9999") is None
    assert get_mitre_technique("") is None


@pytest.mark.parametrize(
    ("rule_id", "expected_technique_id", "expected_name", "expected_tactic_id", "expected_tactic"),
    [
        ("D002", "T1595.003", "Active Scanning: Wordlist Scanning", "TA0043", "Reconnaissance"),
        ("S001", "T1110", "Brute Force", "TA0006", "Credential Access"),
        ("S002", "T1059.004", "Command and Scripting Interpreter: Unix Shell", "TA0002", "Execution"),
    ],
)
def test_mapped_rules_use_suspected_status_and_evidence_rationale(
    rule_id: str,
    expected_technique_id: str,
    expected_name: str,
    expected_tactic_id: str,
    expected_tactic: str,
) -> None:
    assessment = get_rule_assessment(rule_id)
    assert assessment is not None
    assert assessment.classification == "attack_behavior"
    assert len(assessment.mappings) == 1

    mapping = assessment.mappings[0]
    assert mapping.rule_id == rule_id
    assert mapping.technique_id == expected_technique_id
    assert mapping.technique_name == expected_name
    assert mapping.tactic_id == expected_tactic_id
    assert mapping.tactic == expected_tactic
    assert mapping.mapping_status == "suspected"
    assert mapping.rationale.strip()
    assert mapping.caveat.strip()


@pytest.mark.parametrize("rule_id", ["D001", "DB001", "DB002"])
def test_unmapped_insufficient_evidence_rules(rule_id: str) -> None:
    assessment = get_rule_assessment(rule_id)
    assert assessment is not None
    assert assessment.classification == "unmapped_insufficient_evidence"
    assert assessment.mappings == ()
    assert assessment.unmapped_reason is not None and assessment.unmapped_reason.strip()
    assert get_rule_mitre_mappings(rule_id) == ()


def test_htk001_classified_as_deception_tripwire_and_unmapped() -> None:
    assessment = get_rule_assessment("HTK001")
    assert assessment is not None
    assert assessment.classification == "deception_tripwire"
    assert assessment.mappings == ()
    assert assessment.unmapped_reason is not None and assessment.unmapped_reason.strip()
    assert assessment.analytical_note is not None and assessment.analytical_note.strip()
    assert get_rule_mitre_mappings("HTK001") == ()


def test_lookup_helpers_deterministic_and_case_insensitive() -> None:
    assert get_rule_assessment("d002") == get_rule_assessment("D002")
    assert get_rule_assessment("UNKNOWN") is None
    assert get_rule_assessment("") is None

    assert len(get_rule_mitre_mappings("s001")) == 1
    assert get_rule_mitre_mappings("nonexistent") == ()
    assert get_rule_mitre_mappings("   ") == ()

    assert get_rule_ids_for_technique("t1595.003") == ("D002", "D004")
    assert get_rule_ids_for_technique("T1110") == ("D003", "S001", "S003")
    assert get_rule_ids_for_technique("T1059.004") == ("S002",)
    assert get_rule_ids_for_technique("T0000") == ()

    assert get_rule_ids_for_tactic("Reconnaissance") == ("D002", "D004", "D008")
    assert get_rule_ids_for_tactic("ta0043") == ("D002", "D004", "D008")
    assert get_rule_ids_for_tactic("Credential Access") == ("D003", "S001", "S003")
    assert get_rule_ids_for_tactic("TA0006") == ("D003", "S001", "S003")
    assert get_rule_ids_for_tactic("Execution") == ("S002",)
    assert get_rule_ids_for_tactic("TA0002") == ("S002",)
    assert get_rule_ids_for_tactic("Impact") == ()

    collected = collect_mappings_for_rule_ids(["D001", "S002", "d002", "HTK001", "s002", "UNKNOWN"])
    assert [m.rule_id for m in collected] == ["S002", "D002"]
    assert [m.technique_id for m in collected] == ["T1059.004", "T1595.003"]


def test_validation_invariants_reject_invalid_definitions() -> None:
    with pytest.raises(ValueError):
        MitreTechnique(
            technique_id="INVALID",
            name="Bad ID",
            tactic_id="TA0001",
            tactic="Initial Access",
            reference_url="https://attack.mitre.org/",
            summary="Bad technique id format",
        )

    with pytest.raises(ValueError):
        MitreTechnique(
            technique_id="T1110",
            name="Brute Force",
            tactic_id="BAD",
            tactic="Credential Access",
            reference_url="https://attack.mitre.org/",
            summary="Bad tactic id format",
        )

    with pytest.raises(ValueError):
        RuleMitreMapping(
            rule_id="S001",
            technique_id="T9999",
            technique_name="Unknown",
            tactic_id="TA0006",
            tactic="Credential Access",
            rationale="Valid rationale",
            caveat="Valid caveat",
        )

    with pytest.raises(ValueError):
        RuleMitreMapping(
            rule_id="S001",
            technique_id="T1110",
            technique_name="Wrong Name",
            tactic_id="TA0006",
            tactic="Credential Access",
            rationale="Valid rationale",
            caveat="Valid caveat",
        )

    with pytest.raises(ValueError):
        RuleMitreMapping(
            rule_id="S001",
            technique_id="T1110",
            technique_name="Brute Force",
            tactic_id="TA0002",
            tactic="Credential Access",
            rationale="Valid rationale",
            caveat="Valid caveat",
        )

    with pytest.raises(ValueError):
        RuleMitreMapping(
            rule_id="S001",
            technique_id="T1110",
            technique_name="Brute Force",
            tactic_id="TA0006",
            tactic="Credential Access",
            rationale="",
            caveat="Valid caveat",
        )

    valid_mapping = get_rule_mitre_mappings("S001")[0]
    confirmed_mapping = replace(valid_mapping, mapping_status="confirmed")
    with pytest.raises(ValueError):
        RuleMitreAssessment(
            rule_id="S001",
            classification="attack_behavior",
            mappings=(confirmed_mapping,),
        )

    with pytest.raises(ValueError):
        RuleMitreAssessment(
            rule_id="D001",
            classification="unmapped_insufficient_evidence",
            mappings=(valid_mapping,),
            unmapped_reason="Should not carry mappings",
        )

    with pytest.raises(ValueError):
        RuleMitreAssessment(
            rule_id="HTK001",
            classification="deception_tripwire",
            mappings=(),
            unmapped_reason="",
        )
