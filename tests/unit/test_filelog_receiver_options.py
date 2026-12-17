# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Test the poll_interval and exclude_older_than options of the filelog receivers."""

import pytest
from ops.testing import PeerRelation, State, SubordinateRelation

from charms.grafana_agent.v0.cos_agent import CosAgentProviderUnitData
from helpers import get_otelcol_config_file

INVALID_DURATION_MESSAGE = (
    "The exclude_older_than config requires a positive duration of at most 2562047h, "
    "such as '24h' or '1h30m'."
)


def _cos_agent_state(include_log_files, config=None) -> State:
    """Build a state with a postgresql principal declaring `include_log_files`."""
    provider_data = CosAgentProviderUnitData(
        metrics_alert_rules={},
        log_alert_rules={},
        dashboards=[],
        metrics_scrape_jobs=[],
        log_slots=[],
        include_log_files=include_log_files,
    )
    cos_agent_relation = SubordinateRelation(
        "cos-agent",
        remote_app_name="postgresql",
        remote_unit_id=0,
        remote_unit_data={CosAgentProviderUnitData.KEY: provider_data.json()},
    )
    return State(relations=[cos_agent_relation, PeerRelation("peers")], config=config or {})


def test_filelog_poll_interval_is_one_second(ctx, unit_name, config_folder):
    """Scenario: filelog receivers poll every second."""
    # GIVEN a charm with default config
    state = State()

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN the var-log receiver polls every second
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert cfg["receivers"]["filelog/var-log"]["poll_interval"] == "1s"


def test_exclude_older_than_unset_by_default(ctx, unit_name, config_folder):
    """Scenario: without the option, the receiver does not set exclude_older_than."""
    # GIVEN a charm with default config
    state = State()

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN the field is omitted
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert "exclude_older_than" not in cfg["receivers"]["filelog/var-log"]


def test_exclude_older_than_applied_to_filelog_receivers(ctx, unit_name, config_folder):
    """Scenario: exclude_older_than is applied to var-log and cos-agent receivers."""
    # GIVEN a principal declaring log files and exclude_older_than configured
    state = _cos_agent_state(["/opt/app/app.log"], config={"exclude_older_than": "24h"})

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=state)

    # THEN both receivers carry the value
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert cfg["receivers"]["filelog/var-log"]["exclude_older_than"] == "24h"
    assert cfg["receivers"][f"filelog/cos-agent/{unit_name}"]["exclude_older_than"] == "24h"


@pytest.mark.parametrize(
    "value",
    [
        "1",
        "h",
        "1d",
        "1 h",
        "abc",
        "0s",
        "0h",
        "0.0h",
        "0h0m",
        "2562048h",
        "99999999h",
        "2562047h1h",
    ],
)
def test_invalid_exclude_older_than_blocks(ctx, value):
    """Scenario: a value which is not a Go duration blocks the charm."""
    # GIVEN an invalid exclude_older_than
    state = State(config={"exclude_older_than": value})

    # WHEN any event executes the reconciler
    out = ctx.run(ctx.on.update_status(), state=state)

    # THEN the charm is blocked with an explanatory message
    assert out.unit_status.name == "blocked"
    assert out.unit_status.message == INVALID_DURATION_MESSAGE


@pytest.mark.parametrize("value", ["90m", "1h30m", "1.5h", "500ms", "2562047h", "1ns"])
def test_valid_exclude_older_than_durations(ctx, unit_name, config_folder, value):
    """Scenario: valid Go durations are accepted and rendered verbatim."""
    # GIVEN a valid exclude_older_than
    state = State(config={"exclude_older_than": value})

    # WHEN any event executes the reconciler
    out = ctx.run(ctx.on.update_status(), state=state)

    # THEN the charm is not blocked
    assert out.unit_status.name != "blocked"
    # AND the receiver carries the value
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert cfg["receivers"]["filelog/var-log"]["exclude_older_than"] == value
