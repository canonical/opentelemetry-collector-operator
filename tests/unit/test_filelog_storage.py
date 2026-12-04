# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Test that filelog receivers persist read offsets via the file_storage extension.

Regression test for https://github.com/canonical/opentelemetry-collector-operator/issues/161
"""

from ops.testing import State

from helpers import get_otelcol_config_file


def test_filelog_receivers_use_file_storage(ctx, unit_name, config_folder):
    """Scenario: filelog receivers store read offsets in the file_storage extension."""
    # GIVEN a charm with default config

    # WHEN any event executes the reconciler
    ctx.run(ctx.on.update_status(), state=State())

    # THEN the config file exists
    cfg = get_otelcol_config_file(unit_name, config_folder)

    # AND the file_storage extension is registered
    assert "file_storage" in cfg["extensions"], (
        f"Expected the file_storage extension, got: {cfg['extensions']}"
    )

    # AND the filelog/var-log receiver uses it to persist offsets across restarts
    var_log_receiver = cfg["receivers"]["filelog/var-log"]
    assert var_log_receiver["storage"] == "file_storage", (
        f"Expected filelog/var-log to use file_storage, got: {var_log_receiver}"
    )

    # AND new files are still read from the beginning
    assert var_log_receiver["start_at"] == "beginning"
