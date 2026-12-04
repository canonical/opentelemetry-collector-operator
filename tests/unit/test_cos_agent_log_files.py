# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Test that log file globs declared by a principal over cos-agent are scraped."""

import json

import pytest
from ops.testing import PeerRelation, State, SubordinateRelation

from charms.grafana_agent.v0.cos_agent import CosAgentProviderUnitData
from helpers import get_otelcol_config_file

ABSENT = "absent"


def _state(include_log_files, config=None) -> State:
    """Build a state with a postgresql principal declaring `include_log_files`."""
    provider_data = CosAgentProviderUnitData(
        metrics_alert_rules={},
        log_alert_rules={},
        dashboards=[],
        metrics_scrape_jobs=[],
        log_slots=[],
        include_log_files=None if include_log_files == ABSENT else include_log_files,
    )
    databag = json.loads(provider_data.json())
    if include_log_files == ABSENT:
        # an older principal does not know about the field at all
        databag.pop("include_log_files", None)
    cos_agent_relation = SubordinateRelation(
        "cos-agent",
        remote_app_name="postgresql",
        remote_unit_id=0,
        remote_unit_data={CosAgentProviderUnitData.KEY: json.dumps(databag)},
    )
    return State(relations=[cos_agent_relation, PeerRelation("peers")], config=config or {})


def test_log_files_single_receiver_with_principal_topology(ctx, unit_name, config_folder):
    """Scenario: declared globs end up in one receiver labelled with the principal's topology."""
    # GIVEN a principal declaring log globs (with a duplicate)
    state = _state(["/var/log/pg/*.log", "/opt/app/app.log", "/var/log/pg/*.log"])

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN exactly one cos-agent filelog receiver exists
    cfg = get_otelcol_config_file(unit_name, config_folder)
    names = [k for k in cfg["receivers"] if k.startswith("filelog/cos-agent")]
    assert names == ["filelog/cos-agent/otelcol/0"]
    receiver = cfg["receivers"][names[0]]
    # AND it includes the deduplicated globs in order
    assert receiver["include"] == ["/var/log/pg/*.log", "/opt/app/app.log"]
    # AND carries the principal's topology
    attributes = receiver["attributes"]
    assert attributes["juju_application"] == "postgresql"
    assert attributes["juju_unit"] == "postgresql/0"
    assert attributes["job"] == "cos-agent-log-files"
    assert "juju_charm" not in attributes
    # AND it is wired into the logs pipeline
    assert names[0] in cfg["service"]["pipelines"]["logs/otelcol/0"]["receivers"]


def test_log_files_respect_path_exclude(ctx, unit_name, config_folder):
    """Scenario: path_exclude applies to the cos-agent log files receiver."""
    # GIVEN a principal declaring globs and a path_exclude config
    state = _state(["/opt/app/app.log"], config={"path_exclude": "*.gz"})

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN the receiver excludes the configured pattern
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert "*.gz" in cfg["receivers"]["filelog/cos-agent/otelcol/0"]["exclude"]


def test_log_files_excluded_from_var_log(ctx, unit_name, config_folder):
    """Scenario: files declared by the principal are not scraped twice via /var/log."""
    # GIVEN a principal declaring a glob under /var/log and a path_exclude config
    state = _state(["/var/log/pg/*.log"], config={"path_exclude": "*.gz"})

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN the var-log receiver excludes the declared glob
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert cfg["receivers"]["filelog/var-log"]["exclude"] == ["*.gz", "/var/log/pg/*.log"]


@pytest.mark.parametrize("include_log_files", [None, [], ABSENT])
def test_no_log_files_no_receiver_and_var_log_unchanged(
    ctx, unit_name, config_folder, include_log_files
):
    """Scenario: no declared globs (or an older principal) yields no extra receiver."""
    # GIVEN a principal declaring no log globs
    state = _state(include_log_files)

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN no cos-agent filelog receiver exists
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert not [k for k in cfg["receivers"] if k.startswith("filelog/cos-agent")]
    # AND var-log is unchanged
    assert cfg["receivers"]["filelog/var-log"]["exclude"] == [""]

