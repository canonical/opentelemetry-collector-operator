# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Test that per-slot log globs declared by a principal narrow the fstab receiver."""

import json
from unittest.mock import patch

import pytest
from ops.testing import PeerRelation, State, SubordinateRelation

from charms.grafana_agent.v0.cos_agent import CosAgentProviderUnitData
from helpers import get_otelcol_config_file
from snap_fstab import SnapFstab

ABSENT = "absent"

FSTAB = (
    "/snap/charmed-postgresql/42/var/log/postgresql "
    "/snap/grafana-agent/123/shared-logs/charmed-postgresql-logs "
    "none bind,ro 0 0\n"
)
TARGET = "/snap/grafana-agent/123/shared-logs/charmed-postgresql-logs"


def _state(include_slot_files, config=None, log_slots=None, include_slot_files_key=True) -> State:
    """Build a state with a principal declaring per-slot log globs."""
    provider_data = CosAgentProviderUnitData(
        metrics_alert_rules={},
        log_alert_rules={},
        dashboards=[],
        metrics_scrape_jobs=[],
        log_slots=log_slots if log_slots is not None else ["charmed-postgresql:logs"],
        include_slot_files=None if include_slot_files in (None, ABSENT) else include_slot_files,
    )
    databag = json.loads(provider_data.json())
    if include_slot_files == ABSENT or not include_slot_files_key:
        # an older principal does not know about the field at all
        databag.pop("include_slot_files", None)
    cos_agent_relation = SubordinateRelation(
        "cos-agent",
        remote_app_name="postgresql",
        remote_unit_id=0,
        remote_unit_data={CosAgentProviderUnitData.KEY: json.dumps(databag)},
    )
    return State(
        relations=[cos_agent_relation, PeerRelation("peers")],
        config=config or {},
    )


def _mock_fstab(tmp_path, fstab=FSTAB):
    fstab_path = tmp_path / "mock.fstab"
    fstab_path.write_text(fstab)
    return SnapFstab(fstab_path)


def _snap_receiver(cfg):
    names = [k for k in cfg["receivers"] if k.startswith("filelog/charmed-postgresql")]
    assert len(names) == 1, f"Expected one snap receiver, got: {names}"
    return cfg["receivers"][names[0]]


def _run(ctx, tmp_path, state, fstab=FSTAB):
    with patch("charm.SnapFstab", return_value=_mock_fstab(tmp_path, fstab)):
        ctx.run(ctx.on.update_status(), state=state)


def test_slot_globs_narrow_fstab_receiver(ctx, unit_name, config_folder, tmp_path):
    """Scenario: a principal declaring globs for its slot only scrapes matching files."""
    # GIVEN a principal declaring globs for its snap's logs slot
    state = _state({"charmed-postgresql:logs": ["patroni/*.log"]})

    # WHEN any event executes the reconciler
    _run(ctx, tmp_path, state)

    # THEN the snap receiver only includes the declared globs relative to the mount
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_receiver(cfg)["include"] == [f"{TARGET}/patroni/*.log"]


def test_slot_globs_default_is_double_star(ctx, unit_name, config_folder, tmp_path):
    """Scenario: no globs declared (or an older principal) keeps the `**` default."""
    for include_slot_files in (None, ABSENT, {}):
        state = _state(include_slot_files)
        _run(ctx, tmp_path, state)
        cfg = get_otelcol_config_file(unit_name, config_folder)
        assert _snap_receiver(cfg)["include"] == [f"{TARGET}/**"]


def test_slot_globs_multiple_and_deduplicated(ctx, unit_name, config_folder, tmp_path):
    """Scenario: multiple globs are kept in order, duplicates removed."""
    state = _state({"charmed-postgresql:logs": ["patroni/*.log", "postgresql/*.log", "patroni/*.log"]})

    _run(ctx, tmp_path, state)

    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_receiver(cfg)["include"] == [f"{TARGET}/patroni/*.log", f"{TARGET}/postgresql/*.log"]


def test_slot_globs_for_unknown_snap_are_ignored(ctx, unit_name, config_folder, tmp_path):
    """Scenario: globs for a different snap do not affect this mount."""
    state = _state({"other-snap:logs": ["patroni/*.log"]})

    _run(ctx, tmp_path, state)

    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_receiver(cfg)["include"] == [f"{TARGET}/**"]


@pytest.mark.parametrize(
    "globs",
    [
        ["/var/log/*.log"],  # absolute path
        ["../escape/*.log"],  # parent traversal
        ["a/../../b/*.log"],  # traversal in the middle
        [""],  # empty
        ["  "],  # whitespace only
        ["C:\\logs\\*.log"],  # windows-style separator
    ],
)
def test_slot_globs_reject_unsafe_patterns(ctx, unit_name, config_folder, tmp_path, globs):
    """Scenario: unsafe globs are dropped, falling back to the default."""
    state = _state({"charmed-postgresql:logs": globs})

    _run(ctx, tmp_path, state)

    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_receiver(cfg)["include"] == [f"{TARGET}/**"]


def test_slot_globs_keep_valid_entries_when_mixed(ctx, unit_name, config_folder, tmp_path):
    """Scenario: valid globs survive even if other entries are invalid."""
    state = _state({"charmed-postgresql:logs": ["/etc/passwd", "patroni/*.log", "a/../../b"]})

    _run(ctx, tmp_path, state)

    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_receiver(cfg)["include"] == [f"{TARGET}/patroni/*.log"]


def test_slot_globs_malformed_slot_key_ignored(ctx, unit_name, config_folder, tmp_path):
    """Scenario: a malformed slot key does not break the receiver."""
    state = _state({"charmed-postgresql": ["patroni/*.log"]})  # missing :slot

    _run(ctx, tmp_path, state)

    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_receiver(cfg)["include"] == [f"{TARGET}/**"]


def test_slot_globs_combine_with_path_exclude(ctx, unit_name, config_folder, tmp_path):
    """Scenario: path_exclude still applies on top of narrowed includes."""
    state = _state({"charmed-postgresql:logs": ["patroni/*.log"]}, config={"path_exclude": "*.gz"})

    _run(ctx, tmp_path, state)

    cfg = get_otelcol_config_file(unit_name, config_folder)
    receiver = _snap_receiver(cfg)
    assert receiver["include"] == [f"{TARGET}/patroni/*.log"]
    assert "*.gz" in receiver["exclude"]


# Representative separate bind mounts. Slot identity is not present in fstab.
MOUNT_NAMES = ("patroni", "postgresql", "pgbackrest", "pgbouncer")
MOUNT_TARGETS = [f"/snap/grafana-agent/123/shared-logs/{name}" for name in MOUNT_NAMES]
FOUR_MOUNTS = "".join(
    f"/var/snap/charmed-postgresql/common/logs/{name} {target} none bind,ro 0 0\n"
    for name, target in zip(MOUNT_NAMES, MOUNT_TARGETS)
)


def _snap_includes(cfg):
    return sorted(
        receiver["include"]
        for name, receiver in cfg["receivers"].items()
        if name.startswith("filelog/charmed-postgresql")
    )


def test_slot_globs_are_relative_to_each_of_four_mounts(ctx, unit_name, config_folder, tmp_path):
    state = _state({"charmed-postgresql:logs": ["*.log", "*.json"]})
    _run(ctx, tmp_path, state, FOUR_MOUNTS)
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_includes(cfg) == sorted(
        [[f"{target}/*.log", f"{target}/*.json"] for target in MOUNT_TARGETS]
    )


@pytest.mark.parametrize(
    "globs",
    [
        {"charmed-postgresql:logs": ["*.log"]},
        {"charmed-postgresql:logs": ["*.log"], "charmed-postgresql:audit": ["audit.log"]},
        {"charmed-postgresql:logs": ["*.log"], "charmed-postgresql:audit": []},
    ],
)
def test_multiple_slots_keep_all_four_mounts_unfiltered(
    ctx, unit_name, config_folder, tmp_path, globs
):
    state = _state(globs, log_slots=["charmed-postgresql:logs", "charmed-postgresql:audit"])
    _run(ctx, tmp_path, state, FOUR_MOUNTS)
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_includes(cfg) == sorted([[f"{target}/**"] for target in MOUNT_TARGETS])


def test_undeclared_slot_of_same_snap_does_not_filter(ctx, unit_name, config_folder, tmp_path):
    state = _state({"charmed-postgresql:audit": ["audit.log"]})
    _run(ctx, tmp_path, state, FOUR_MOUNTS)
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_includes(cfg) == sorted([[f"{target}/**"] for target in MOUNT_TARGETS])


def test_undeclared_slot_does_not_modify_declared_filter(ctx, unit_name, config_folder, tmp_path):
    state = _state({"charmed-postgresql:logs": ["*.log"], "charmed-postgresql:audit": ["audit*"]})
    _run(ctx, tmp_path, state, FOUR_MOUNTS)
    cfg = get_otelcol_config_file(unit_name, config_folder)
    assert _snap_includes(cfg) == sorted([[f"{target}/*.log"] for target in MOUNT_TARGETS])
