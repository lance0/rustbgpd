"""Repeatable PolicyService and PeerGroupService operations."""

import grpc
import rustbgpd_pb2 as pb


POLICY_FIXTURE = "repeat-policy-fixture"
POLICY_TEMP = "repeat-policy-temp"
NEIGHBOR_SET_FIXTURE = "repeat-neighborset-fixture"
NEIGHBOR_SET_TEMP = "repeat-neighborset-temp"
PEER_GROUP_FIXTURE = "repeat-peergroup-fixture"
PEER_GROUP_TEMP = "repeat-peergroup-temp"

RPOL_SOURCE = """policy repeat-candidate {
 term pass-all { accept }
}
"""


def _policy(default_action, prefix):
    return pb.PolicyDefinition(
        default_action=default_action,
        statements=[pb.PolicyStatement(action=default_action, prefix=prefix)],
    )


def _neighbor_set(address, asn):
    return pb.NeighborSetDefinition(addresses=[address], remote_asns=[asn])


def _peer_group(hold_time):
    return pb.PeerGroupDefinition(hold_time=hold_time)


def _check_policy(definition, action, prefix):
    assert definition.default_action == action, definition
    assert [(s.action, s.prefix) for s in definition.statements] == [(action, prefix)], definition


def _check_set(definition, address, asn):
    assert list(definition.addresses) == [address], definition
    assert list(definition.remote_asns) == [asn], definition
    assert not definition.peer_groups, definition


def _expect_or_success(call, expected):
    """Run call; accept only the explicitly documented idle-session error."""
    try:
        return call()
    except grpc.RpcError as error:
        code = error.code()
        detail = error.details() or ""
        if any(code == allowed and text in detail for allowed, text in expected):
            return None
        raise


def setup(lab):
    lab.rpc("SetPolicy", name=POLICY_FIXTURE, definition=_policy("permit", "10.0.0.0/8"))
    lab.defer(lambda: lab.rpc("DeletePolicy", name=POLICY_FIXTURE))
    lab.rpc("SetNeighborSet", name=NEIGHBOR_SET_FIXTURE,
            definition=_neighbor_set(lab.peer, 65001))
    lab.defer(lambda: lab.rpc("DeleteNeighborSet", name=NEIGHBOR_SET_FIXTURE))
    lab.rpc("SetPeerGroup", name=PEER_GROUP_FIXTURE, definition=_peer_group(30))
    lab.defer(lambda: lab.rpc("DeletePeerGroup", name=PEER_GROUP_FIXTURE))


def operations(lab):
    def list_policies():
        response = lab.rpc("ListPolicies")
        policies = {policy.name: policy.definition for policy in response.policies}
        _check_policy(policies[POLICY_FIXTURE], "permit", "10.0.0.0/8")

    def get_policy():
        response = lab.rpc("GetPolicy", name=POLICY_FIXTURE)
        assert response.name == POLICY_FIXTURE
        _check_policy(response.definition, "permit", "10.0.0.0/8")

    def set_policy():
        lab.rpc("SetPolicy", name=POLICY_TEMP, definition=_policy("permit", "198.51.100.0/24"))
        try:
            _check_policy(lab.rpc("GetPolicy", name=POLICY_TEMP).definition,
                          "permit", "198.51.100.0/24")
            lab.rpc("SetPolicy", name=POLICY_TEMP,
                    definition=_policy("deny", "203.0.113.0/24"))
            _check_policy(lab.rpc("GetPolicy", name=POLICY_TEMP).definition,
                          "deny", "203.0.113.0/24")
        finally:
            lab.rpc("DeletePolicy", name=POLICY_TEMP)

    def list_neighbor_sets():
        response = lab.rpc("ListNeighborSets")
        sets = {item.name: item.definition for item in response.neighbor_sets}
        _check_set(sets[NEIGHBOR_SET_FIXTURE], lab.peer, 65001)

    def get_neighbor_set():
        response = lab.rpc("GetNeighborSet", name=NEIGHBOR_SET_FIXTURE)
        assert response.name == NEIGHBOR_SET_FIXTURE
        _check_set(response.definition, lab.peer, 65001)

    def set_neighbor_set():
        lab.rpc("SetNeighborSet", name=NEIGHBOR_SET_TEMP,
                definition=_neighbor_set(lab.peer, 65001))
        try:
            _check_set(lab.rpc("GetNeighborSet", name=NEIGHBOR_SET_TEMP).definition,
                       lab.peer, 65001)
            lab.rpc("SetNeighborSet", name=NEIGHBOR_SET_TEMP,
                    definition=_neighbor_set("198.51.100.1", 65002))
            _check_set(lab.rpc("GetNeighborSet", name=NEIGHBOR_SET_TEMP).definition,
                       "198.51.100.1", 65002)
        finally:
            lab.rpc("DeleteNeighborSet", name=NEIGHBOR_SET_TEMP)

    def get_global_policy_chains():
        response = lab.rpc("GetGlobalPolicyChains")
        assert not response.import_policy_names and not response.export_policy_names

    def set_global_import_chain():
        lab.rpc("SetGlobalImportChain", policy_names=[POLICY_FIXTURE])
        lab.rpc("ClearGlobalImportChain")

    def set_global_export_chain():
        lab.rpc("SetGlobalExportChain", policy_names=[POLICY_FIXTURE])
        lab.rpc("ClearGlobalExportChain")

    def get_neighbor_policy_chains():
        response = lab.rpc("GetNeighborPolicyChains", address=lab.peer)
        assert response.address == lab.peer
        assert not response.import_policy_names and not response.export_policy_names

    def set_neighbor_import_chain():
        lab.rpc("SetNeighborImportChain", address=lab.peer, policy_names=[POLICY_FIXTURE])
        lab.rpc("ClearNeighborImportChain", address=lab.peer)

    def set_neighbor_export_chain():
        lab.rpc("SetNeighborExportChain", address=lab.peer, policy_names=[POLICY_FIXTURE])
        lab.rpc("ClearNeighborExportChain", address=lab.peer)

    def explain_import_policy():
        response = lab.rpc(
            "ExplainImportPolicy",
            peer_address=lab.peer,
            afi_safi=pb.ADDRESS_FAMILY_IPV4_UNICAST,
            prefix="198.51.100.0",
            prefix_length=24,
        )
        assert response.peer_address == lab.peer
        assert (response.prefix, response.prefix_length) == ("198.51.100.0", 24)
        assert response.matches

    def test_policy():
        response = lab.rpc(
            "TestPolicy",
            rpol_source=RPOL_SOURCE,
            policy="repeat-candidate",
            direction="export",
            limit=10,
        )
        assert response.compiled and not response.diagnostics, response.diagnostics
        assert response.routes_evaluated == response.accepted + response.rejected

    def compare_policy():
        response = _expect_or_success(
            lambda: lab.rpc(
                "ComparePolicy",
                rpol_source=RPOL_SOURCE,
                policies=["repeat-candidate"],
                peer=lab.peer,
                direction="export",
            ),
            [(grpc.StatusCode.FAILED_PRECONDITION, "no live outbound registration")],
        )
        if response is not None:
            assert response.compiled and response.direction == "export", response.diagnostics

    def get_policy_stats():
        response = lab.rpc("GetPolicyStats", direction="both")
        assert all(chain.direction in ("import", "export") for chain in response.chains)
        assert all(dataset.kind in ("prefix-set", "asn-set", "community-set")
                   for dataset in response.datasets)

    def list_rejected_routes():
        response = _expect_or_success(
            lambda: lab.rpc("ListRejectedRoutes", peer_address=lab.peer),
            [(grpc.StatusCode.NOT_FOUND, "no live session for peer")],
        )
        if response is not None:
            assert response.peer_address == lab.peer

    def list_pre_policy_routes():
        response = _expect_or_success(
            lambda: lab.rpc("ListPrePolicyRoutes", peer_address=lab.peer),
            [(grpc.StatusCode.NOT_FOUND, "no session for neighbor")],
        )
        if response is not None:
            assert response.peer_address == lab.peer

    def get_validation_policy_posture():
        response = lab.rpc("GetValidationPolicyPosture")
        assert response.HasField("rpki_invalid") and response.HasField("aspa_invalid")

    def list_conditional_advertisements():
        response = lab.rpc("ListConditionalAdvertisements")
        names = [definition.name for definition in response.definitions]
        assert names == sorted(set(names))

    def list_peer_groups():
        response = lab.rpc("ListPeerGroups")
        names = [group.name for group in response.peer_groups]
        assert names == sorted(names)
        assert PEER_GROUP_FIXTURE in names

    def get_peer_group():
        response = lab.rpc("GetPeerGroup", name=PEER_GROUP_FIXTURE)
        assert response.name == PEER_GROUP_FIXTURE
        assert response.definition.hold_time == 30

    def set_peer_group():
        lab.rpc("SetPeerGroup", name=PEER_GROUP_TEMP, definition=_peer_group(30))
        try:
            assert lab.rpc("GetPeerGroup", name=PEER_GROUP_TEMP).definition.hold_time == 30
            lab.rpc("SetPeerGroup", name=PEER_GROUP_TEMP, definition=_peer_group(45))
            assert lab.rpc("GetPeerGroup", name=PEER_GROUP_TEMP).definition.hold_time == 45
        finally:
            lab.rpc("DeletePeerGroup", name=PEER_GROUP_TEMP)

    def set_neighbor_peer_group():
        lab.rpc("SetNeighborPeerGroup", address=lab.peer, peer_group=PEER_GROUP_FIXTURE)
        lab.rpc("ClearNeighborPeerGroup", address=lab.peer)

    return {
        "ListPolicies": list_policies,
        "GetPolicy": get_policy,
        "SetPolicy+GetPolicy+DeletePolicy": set_policy,
        "ListNeighborSets": list_neighbor_sets,
        "GetNeighborSet": get_neighbor_set,
        "SetNeighborSet+GetNeighborSet+DeleteNeighborSet": set_neighbor_set,
        "GetGlobalPolicyChains": get_global_policy_chains,
        "SetGlobalImportChain+ClearGlobalImportChain": set_global_import_chain,
        "SetGlobalExportChain+ClearGlobalExportChain": set_global_export_chain,
        "GetNeighborPolicyChains": get_neighbor_policy_chains,
        "SetNeighborImportChain+ClearNeighborImportChain": set_neighbor_import_chain,
        "SetNeighborExportChain+ClearNeighborExportChain": set_neighbor_export_chain,
        "ExplainImportPolicy": explain_import_policy,
        "TestPolicy": test_policy,
        "ComparePolicy": compare_policy,
        "GetPolicyStats": get_policy_stats,
        "ListRejectedRoutes": list_rejected_routes,
        "ListPrePolicyRoutes": list_pre_policy_routes,
        "GetValidationPolicyPosture": get_validation_policy_posture,
        "ListConditionalAdvertisements": list_conditional_advertisements,
        "ListPeerGroups": list_peer_groups,
        "GetPeerGroup": get_peer_group,
        "SetPeerGroup+GetPeerGroup+DeletePeerGroup": set_peer_group,
        "SetNeighborPeerGroup+ClearNeighborPeerGroup": set_neighbor_peer_group,
    }
