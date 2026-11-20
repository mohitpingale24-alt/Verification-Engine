from backend.validation.authority_mutations import transitions
from scripts.validate_authority_mutations import run


def test_complete_finite_transition_mapping():
    report = run()
    assert report['configurations'] == 32
    assert report['states'] == report['agreements'] == 4096
    assert report['unknown_states'] == 0


def test_trust_deny_survives_additional_allow_and_boundary_removal_reopens_key_use():
    config = (False, True, True, True, True)
    assert not any(edge[1] == 'sts:AssumeRole' for edge in transitions(1, config))
    assert not any(edge[1] == 'kms:DisableKey' for edge in transitions(4, config))
    assert any(edge[1] == 'kms:DisableKey' for edge in transitions(4 | 2, config))


def test_parent_denial_does_not_revoke_held_derived_session():
    config = (True, False, False, True, True)
    edges = transitions(4 | 16, config)
    assert edges and all(edge[0] == 'derived' for edge in edges)
    assert not transitions(4 | 16 | 32, config)
