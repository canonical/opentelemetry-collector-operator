# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Feature: alert rules received over cos-agent are dropped when the relation is removed."""

import json
from dataclasses import replace

from charms.grafana_agent.v0.cos_agent import CosAgentPeersUnitData, CosAgentProviderUnitData
from ops.testing import PeerRelation, Relation, State, SubordinateRelation

ALERT_NAME = "PrincipalIsDown"


def test_alert_rules_are_dropped_when_cos_agent_is_removed(ctx):
    # GIVEN a principal related over both juju-info and cos-agent, sending an alert rule
    rule = {"alert": ALERT_NAME, "expr": "up == 0", "labels": {}, "annotations": {}}
    provider_data = CosAgentProviderUnitData(
        metrics_alert_rules={"groups": [{"name": "principal", "rules": [rule]}]},
        log_alert_rules={},
        dashboards=[],
        metrics_scrape_jobs=[],
        log_slots=[],
    )
    cos_agent = SubordinateRelation(
        "cos-agent",
        remote_app_name="principal",
        remote_unit_data={CosAgentProviderUnitData.KEY: provider_data.json()},
    )
    juju_info = SubordinateRelation("juju-info", remote_app_name="principal")
    peers = PeerRelation("peers")
    remote_write = Relation("send-remote-write")
    state = ctx.run(
        ctx.on.relation_changed(cos_agent),
        State(relations=[cos_agent, juju_info, peers, remote_write], leader=True),
    )
    assert ALERT_NAME in state.get_relation(remote_write.id).local_app_data["alert_rules"]

    # WHEN only the cos-agent relation is removed
    state = ctx.run(
        ctx.on.relation_departed(state.get_relation(cos_agent.id), remote_unit=0), state
    )
    state = replace(state, relations=[r for r in state.relations if r.id != cos_agent.id])
    state = ctx.run(ctx.on.update_status(), state)

    # THEN the rule is gone from the peer data
    peer_data = state.get_relation(peers.id).local_unit_data
    stored = json.loads(peer_data[f"{CosAgentPeersUnitData.KEY}-principal/0"])
    assert not stored["metrics_alert_rules"]
    # AND the rule is no longer forwarded
    assert ALERT_NAME not in state.get_relation(remote_write.id).local_app_data["alert_rules"]
