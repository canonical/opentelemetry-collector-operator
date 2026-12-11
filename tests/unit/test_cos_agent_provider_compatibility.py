# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Test COS agent provider argument compatibility."""

import inspect
from types import SimpleNamespace

from charms.grafana_agent.v0.cos_agent import (
    COSAgentProvider,
    COSAgentRequirer,
    CosAgentProviderUnitData,
)


def test_provider_legacy_positional_arguments_and_new_keyword_arguments():
    signature = inspect.signature(COSAgentProvider)
    args = signature.bind(
        "charm", "cos-agent", [], "metrics", "logs", True, ["snap:logs"],
        ["dashboards"], ["event"], ["otlp_http"],
        include_log_files=["/var/log/*.log"], include_slot_files={"snap:logs": ["*.log"]},
    ).arguments
    assert args["dashboard_dirs"] == ["dashboards"]
    assert args["refresh_events"] == ["event"]
    assert args["tracing_protocols"] == ["otlp_http"]
    assert args["include_log_files"] == ["/var/log/*.log"]
    assert args["include_slot_files"] == {"snap:logs": ["*.log"]}


def _data(slots, globs):
    return CosAgentProviderUnitData(
        metrics_alert_rules={}, log_alert_rules={}, dashboards=[], metrics_scrape_jobs=[],
        log_slots=slots, include_slot_files=globs,
    )


def test_slot_globs_only_from_declaring_principals():
    remote = SimpleNamespace(_remote_data=[
        (_data(["snap:logs"], {"snap:logs": ["*.log"]}), None),
        (_data(["other:logs"], {"snap:logs": ["secret*"], "other:logs": ["app.log"]}), None),
    ])
    assert COSAgentRequirer.include_slot_files.fget is not None
    assert COSAgentRequirer.include_slot_files.fget(remote) == {
        "snap:logs": ["*.log"], "other:logs": ["app.log"],
    }


def test_slot_globs_unfiltered_declaration_takes_precedence():
    remote = SimpleNamespace(_remote_data=[
        (_data(["snap:logs"], {"snap:logs": ["*.log"]}), None),
        (_data(["snap:logs"], None), None),
    ])
    assert COSAgentRequirer.include_slot_files.fget is not None
    assert COSAgentRequirer.include_slot_files.fget(remote) == {}
