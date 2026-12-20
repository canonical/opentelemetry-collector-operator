#!/usr/bin/env python3
# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.
"""A Juju charm for OpenTelemetry Collector on machines."""

import logging
import os
import re
import shutil
import socket
import subprocess
from decimal import Decimal
from pathlib import Path

from typing import Any, Dict, List, Mapping, Optional, Set, cast

import ops
from charmlibs.pathops import LocalPath
from charms.grafana_agent.v0.cos_agent import COSAgentRequirer
from charms.loki_k8s.v1.loki_push_api import LokiPushApiProvider
from charms.prometheus_k8s.v0.prometheus_scrape import MetricsEndpointConsumer
from charms.operator_libs_linux.v2 import snap  # type: ignore
from charms.operator_libs_linux.v2.snap import JSONAble, SnapAPIError, SnapError  # type: ignore
from cosl import JujuTopology, MandatoryRelationPairs
from ops import BlockedStatus, CharmBase, RelationChangedEvent
from ops.model import ActiveStatus, MaintenanceStatus, WaitingStatus
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_fixed

import integrations
from config_builder import (
    Component,
    Port,
    build_port_map,
    parse_node_exporter_disabled_collectors,
    sha256,
)
from config_manager import ConfigManager
from utils import hash_ca_cert_dir
from constants import (
    CERT_DIR,
    CONFIG_FOLDER,
    DASHBOARDS_DEST_PATH,
    EXTERNAL_CONFIG_SECRETS_DIR,
    LOKI_RULES_DEST_PATH,
    METRICS_RULES_DEST_PATH,
    NODE_EXPORTER_MANAGED_COLLECTORS,
    NODE_EXPORTER_TEXTFILE_DIRECTORY,
    RECV_CA_CERT_FOLDER_PATH,
    SERVER_CA_CERT_PATH,
    SERVER_CERT_PATH,
    SERVER_CERT_PRIVATE_KEY_PATH,
)
from singleton_snap import SingletonSnapManager, normalize_unit_name
from snap_fstab import SnapFstab
from snap_management import (
    SnapMap,
    SnapServiceError,
    SnapSpecError,
    install_snap,
)

# Log messages can be retrieved using juju debug-log
logger = logging.getLogger(__name__)
VALID_LOG_LEVELS = ["info", "debug", "warning", "error", "critical"]
# Go duration made of <number><unit> segments (no days; `µs` deliberately not accepted)
FILELOG_DURATION_PATTERN = r"^(\d+(\.\d+)?(ns|us|ms|s|m|h))+$"
FILELOG_DURATION_SEGMENT = re.compile(r"(\d+(?:\.\d+)?)(ns|us|ms|s|m|h)")
_NS_PER_UNIT = {
    "ns": 1,
    "us": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60_000_000_000,
    "h": 3_600_000_000_000,
}
# Go's time.ParseDuration overflows past 2562047h47m16s and the collector then fails to start
FILELOG_MAX_DURATION_HOURS = 2562047
FILELOG_MAX_DURATION_NS = FILELOG_MAX_DURATION_HOURS * _NS_PER_UNIT["h"]


def is_valid_filelog_duration(value: str) -> bool:
    """Whether `value` is a Go duration of at least 1ns and at most FILELOG_MAX_DURATION_HOURS."""
    if not re.fullmatch(FILELOG_DURATION_PATTERN, value):
        return False
    total_ns = sum(
        Decimal(number) * _NS_PER_UNIT[unit]
        for number, unit in FILELOG_DURATION_SEGMENT.findall(value)
    )
    return 1 <= total_ns <= FILELOG_MAX_DURATION_NS


def validate_cert(cert: str) -> bool:
    """Validate certificate content using PEM format validation.

    Args:
        cert: Certificate content to validate

    Returns:
        True if the certificate has valid PEM format, False otherwise
    """
    pem_pattern = r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----"
    return bool(re.search(pem_pattern, cert, re.DOTALL))


def validate_private_key(key: str) -> bool:
    """Validate private key content using PEM format validation.

    Args:
        key: Private key content to validate

    Returns:
        True if the key has a valid PEM format, False otherwise
    """
    pem_pattern = r"-----BEGIN( .*)? PRIVATE KEY-----(.*?)-----END( .*)? PRIVATE KEY-----"
    return bool(re.search(pem_pattern, key, re.DOTALL))


# scheme://[user[:pass]@]host[:port][/], where the host is a hostname, an IPv4 address
# or a bracketed IPv6 address. Keep in sync with `is_valid_proxy_url` in the snap's
# configure hook (opentelemetry-collector-snap: {latest,0.130}/snap/hooks/configure).
_PROXY_URL_PATTERN = re.compile(
    r"^(https?|socks5h?)://([^/]*@)?([a-z0-9.-]+|\[[0-9a-f:.]+\])(?::([0-9]{1,5}))?/?$"
)
# the scheme and the credentials (userinfo) part of a proxy URL, used for redaction
_PROXY_USERINFO_PATTERN = re.compile(
    r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://)?.*@", re.DOTALL
)


def _is_valid_proxy_url(url: str) -> bool:
    """Whether the snap's configure hook would accept this proxy URL.

    The rules are the hook's: one of the schemes below (case-insensitive), a hostname,
    an IPv4 address or a bracketed IPv6 address, an optional port in the 1-65535 range
    and an optional trailing slash.
    """
    # fullmatch, as `$` would also accept a trailing newline
    match = _PROXY_URL_PATTERN.fullmatch(url.lower())
    if match is None:
        return False
    return match.group(4) is None or 1 <= int(match.group(4)) <= 65535


def _redact_proxy_credentials(url: str) -> str:
    """Mask the credentials embedded in a proxy URL before logging or showing it."""
    return _PROXY_USERINFO_PATTERN.sub(r"\g<scheme>***@", url)


def _validate_proxy_config(config: Mapping[str, str]) -> Optional[str]:
    """Validate the proxy settings the charm would apply to the collector snap.

    The rules match the snap's configure hook, which has the final say: a value the
    hook rejects makes `snap set` fail and would error the hook instead of blocking
    the unit.

    Args:
        config: proxy snap options, as built by `OpenTelemetryCollectorCharm._proxy_snap_config`

    Returns:
        An error message naming the offending Juju model setting, or None if the
        settings are valid.
    """
    for option in ("https-proxy", "http-proxy"):
        value = config.get(option, "")
        if value and not _is_valid_proxy_url(value):
            return (
                f'Invalid juju-{option} "{_redact_proxy_credentials(value)}": expected '
                "scheme://[user[:pass]@]host[:port][/], with an http://, https://, "
                "socks5:// or socks5h:// scheme"
            )
    return None


# TODO: move this method outside of charm.py together with the cos-agent integrations
def _filelog_receiver_config(
    include: List[str],
    exclude: List[str],
    attributes: Dict[str, Optional[str]],
    exclude_older_than: str = "",
) -> Dict[str, Any]:
    """Build the config for the filelog receiver."""
    config: Dict[str, Any] = {
        "include": include,
        "start_at": "beginning",
        "poll_interval": "1s",
        "storage": "file_storage",
        "include_file_name": True,
        "include_file_path": True,
        "attributes": attributes,
        "operators": [
            # Add file name to 'filename' label
            {
                "type": "copy",
                "from": 'attributes["log.file.path"]',
                "to": 'attributes["filename"]',
            },
            # Add file path to `path` label
            {
                "type": "add",
                "field": "attributes.path",
                "value": 'EXPR(let lastSlashIndex = lastIndexOf(attributes["log.file.path"], "/"); attributes["log.file.path"][:lastSlashIndex])',
            },
        ],
    }
    if exclude:
        config["exclude"] = exclude
    if exclude_older_than:
        config["exclude_older_than"] = exclude_older_than
    return config


def is_tls_ready() -> bool:
    """Return True if the server cert and private key are present on disk."""
    return (
        LocalPath(SERVER_CERT_PATH).exists() and LocalPath(SERVER_CERT_PRIVATE_KEY_PATH).exists()
    )


def refresh_certs():
    """Run `update-ca-certificates` to refresh the trusted system certs."""
    subprocess.run(["update-ca-certificates", "--fresh"], check=True)


def event() -> str:
    """Return Juju hook|action name.

    Refs:
    - https://github.com/juju/juju/blob/cbb05654c7444dd6bee29e49aff16339f02c34f9/docs/reference/action.md?plain=1#L55
    - https://github.com/juju/juju/blob/cbb05654c7444dd6bee29e49aff16339f02c34f9/docs/reference/hook.md?plain=1#L1088
    """
    return os.environ.get("JUJU_HOOK_NAME") or os.environ.get("JUJU_ACTION_NAME", "")


def _get_missing_mandatory_relations(charm: CharmBase) -> Optional[str]:
    """Check whether mandatory relations are in place.

    The charm can use this information to set BlockedStatus.
    Without any matching outgoing relation, the collector could incur data loss.
    Incoming relations are evaluated with AND, while outgoing relations with OR.

    Returns:
        A string containing the missing relations in string format, or None if
        all the mandatory relation pairs are present.
    """
    relation_pairs = MandatoryRelationPairs(
        pairs={
            "cos-agent": [  # must be paired with:
                {"cloud-config"},  # or
                {"send-remote-write"},  # or
                {"send-loki-logs"},  # or
                {"grafana-dashboards-provider"},  # or
                {"send-otlp"},  # or
            ],
            "juju-info": [  # must be paired with:
                {"cloud-config"},  # or
                {"send-remote-write"},  # or
                {"send-loki-logs"},  # or
                {"send-otlp"},  # or
            ],
        }
    )
    active_relations = {name for name, relation in charm.model.relations.items() if relation}
    missing_str = relation_pairs.get_missing_as_str(*active_relations)
    return missing_str or None


class OpenTelemetryCollectorCharm(ops.CharmBase):
    """Charm the service."""

    loki_provider: LokiPushApiProvider
    metrics_consumer: MetricsEndpointConsumer

    def __init__(self, framework: ops.Framework):
        super().__init__(framework)
        self.external_configs: List[Dict[str, Any]] = []
        self.external_secret_files: Dict[str, str] = {}
        if event() in ("install", "upgrade-charm"):
            self._install_snaps()
        elif event() == "remove":
            # NOTE: We need to clean up the config file and uninstall the snap(s). If we do this
            # on the stop hook, then it will be reverted by the reconciler on `peer_relation_*`
            # hooks. Instead of filtering out these hooks, we do everything in the remove hook.
            # https://documentation.ubuntu.com/juju/3.6/reference/hook/#remove
            self._cleanup_certificates_on_remove()
            self._remove_node_exporter()
            self._remove_opentelemetry_collector()
            return

        self._reconcile()

    def _reconcile(self):
        # Re-assert this unit's snap registrations. These lockfiles are reference counts, read
        # on removal to decide whether the last unit standing may uninstall a shared snap, so
        # they belong to the desired state. Registering only on install/upgrade-charm left a
        # lockfile that was deleted out of band missing until the next `juju refresh`.
        # Refs https://github.com/canonical/opentelemetry-collector-operator/issues/208
        self._register_snaps()

        insecure_skip_verify = cast(bool, self.config.get("tls_insecure_skip_verify"))
        # NOTE: Only the leader aggregates alerts, to prevent duplication. COS Agent alerts
        # come from peer data, so the leader can access all of them, regardless where multiple
        # principals are located.
        if self.unit.is_leader():
            integrations.cleanup(self.charm_dir.absolute())

        # Integrate with TLS relations.
        # NOTE: receive_ca_cert writes the CA files under RECV_CA_CERT_FOLDER_PATH; its
        # returned hash is intentionally not used as a restart trigger (see the
        # hash_ca_cert_dir call below, which hashes the materialized files instead).
        integrations.receive_ca_cert(
            self,
            recv_ca_cert_folder_path=LocalPath(RECV_CA_CERT_FOLDER_PATH),
        )
        server_cert_hash = integrations.receive_server_cert(
            self,
            server_cert_path=LocalPath(SERVER_CERT_PATH),
            private_key_path=LocalPath(SERVER_CERT_PRIVATE_KEY_PATH),
            root_ca_cert_path=LocalPath(SERVER_CA_CERT_PATH),
        )
        # Refresh system certs
        # This must be run after receive_ca_cert and/or receive_server_cert because they update
        # certs in the /usr/local/share/ca-certificates directory
        # Only refresh certs when they actually change (upgrade-charm or cert relation changes)
        current_event = event()

        if current_event in (
            "upgrade-charm",
            "receive-ca-cert-relation-changed",
            "receive-server-cert-relation-changed",
            "reconcile",
        ):
            refresh_certs()

        # Global scrape configs
        global_configs = {
            "global_scrape_interval": cast(str, self.config.get("global_scrape_interval")),
            "global_scrape_timeout": cast(str, self.config.get("global_scrape_timeout")),
        }
        for name, global_config in global_configs.items():
            pattern = r"^\d+[ywdhms]$"
            match = re.fullmatch(pattern, global_config)
            if not match:
                self.unit.status = BlockedStatus(
                    f"The {name} config requires format: '\\d+[ywdhms]'."
                )
                return

        # Filelog receiver max file age; empty means disabled
        exclude_older_than = cast(str, self.config.get("exclude_older_than", "")).strip()
        if exclude_older_than and not is_valid_filelog_duration(exclude_older_than):
            self.unit.status = BlockedStatus(
                "The exclude_older_than config requires a positive duration of at most "
                f"{FILELOG_MAX_DURATION_HOURS}h, such as '24h' or '1h30m'."
            )
            return

        # Parse port overrides from Juju config
        try:
            port_map = build_port_map(cast(str, self.config.get("ports")))
        except ValueError as e:
            self.unit.status = BlockedStatus(f"Invalid ports config: {e}")
            return

        # Create the config manager
        topology = JujuTopology.from_charm(self)
        topology_labels = {
            "juju_charm": topology.charm_name,
            "juju_model": topology.model,
            "juju_model_uuid": topology.model_uuid,
            "juju_application": topology.application,
            "juju_unit": topology.unit,
        }
        config_manager = ConfigManager(
            unit_name=self.unit.name,
            hostname=socket.gethostname(),
            global_scrape_interval=global_configs["global_scrape_interval"],
            global_scrape_timeout=global_configs["global_scrape_timeout"],
            receiver_tls=is_tls_ready(),
            insecure_skip_verify=cast(bool, self.config.get("tls_insecure_skip_verify")),
            queue_size=cast(int, self.config.get("queue_size")),
            max_elapsed_time_min=cast(int, self.config.get("max_elapsed_time_min")),
            ports=port_map,
            internal_host=socket.getfqdn(),
            topology_labels=topology_labels,
        )

        # Tracing setup
        requested_tracing_protocols = integrations.receive_traces(self, tls=is_tls_ready(), ports=port_map)
        config_manager.add_traces_ingestion(requested_tracing_protocols)
        # Add default processors to traces
        config_manager.add_traces_processing(
            sampling_rate_charm=cast(float, self.config.get("tracing_sampling_rate_charm")),
            sampling_rate_workload=cast(float, self.config.get("tracing_sampling_rate_workload")),
            sampling_rate_error=cast(float, self.config.get("tracing_sampling_rate_error")),
        )
        tracing_endpoints = integrations.send_traces(self)
        for rel_id, endpoint in sorted(tracing_endpoints.items()):
            config_manager.add_traces_forwarding(endpoint, identifier=rel_id)
        if tracing_endpoints:
            integrations.send_charm_traces(self)

        # COS Agent setup
        cos_agent = COSAgentRequirer(
            self,
            # NOTE: We pass True because the COS Agent library silently enforces the presence of
            # an outgoing traces relation; the collector instead can always receive traces, due
            # to our use of the nopexporter.
            is_tracing_ready=lambda: True,
        )
        cos_agent_relations = self.model.relations.get("cos-agent", [])
        # Trigger _on_relation_data_changed so that data from cos-agent is stored in the peer relation
        # TODO: instead of calling a private method, expose a public one in the COS Agent library
        for relation in cos_agent_relations:
            if not relation.units:
                continue
            changed_event = RelationChangedEvent(
                handle=self.handle,
                relation=relation,
                app=relation.app,
                unit=next(iter(relation.units)),  # subordinate relations only have one unit
            )
            cos_agent._on_relation_data_changed(changed_event)
        ## Node exporter metrics
        config_manager.config.add_component(
            Component.receiver,
            name="prometheus/node-exporter",
            config={
                "config": {
                    "scrape_configs": [
                        {
                            # This job name is overwritten with "otelcol" when remote-writing
                            "job_name": f"juju_{topology.identifier}_node-exporter",
                            "scrape_interval": "60s",
                            "static_configs": [
                                {
                                    "targets": [
                                        f"0.0.0.0:{port_map[Port.node_exporter.name]}"
                                    ],
                                    "labels": {
                                        "instance": socket.getfqdn(),
                                        "juju_charm": topology.charm_name,
                                        "juju_model": topology.model,
                                        "juju_model_uuid": topology.model_uuid,
                                        "juju_application": topology.application,
                                    },
                                }
                            ],
                        }
                    ],
                }
            },
            pipelines=[f"metrics/{self.unit.name}"],
        )
        ## COS Agent metrics
        if cos_agent.metrics_jobs:
            config_manager.config.add_component(
                Component.receiver,
                f"prometheus/cos-agent/{self.unit.name}",
                {"config": {"scrape_configs": cos_agent.metrics_jobs}},
                pipelines=[f"metrics/{self.unit.name}"],
            )
        if self.unit.is_leader():
            integrations._add_alerts(
                alerts=cos_agent.metrics_alerts,
                dest_path=self.charm_dir.absolute().joinpath(METRICS_RULES_DEST_PATH),
            )
        ## COS Agent logs
        ### Connect logging snap endpoints
        for plug in cos_agent.snap_log_endpoints:
            try:
                self.snap("opentelemetry-collector").connect(
                    "logs", service=plug.owner, slot=plug.name
                )
            except snap.SnapError as e:
                logger.error(f"error connecting plug {plug} to opentelemetry-collector:logs")
                logger.error(e.message)
                # TODO: should we fail loudly and error?
        endpoint_owners = {
            endpoint.owner: {
                "juju_application": topology.application,
                "juju_unit": topology.unit,
            }
            for endpoint, topology in cos_agent.snap_log_endpoints_with_topology
        }
        otelcol_fstab = SnapFstab(
            LocalPath("/var/lib/snapd/mount/snap.opentelemetry-collector.fstab")
        )
        path_exclusions = cast(str, self.config.get("path_exclude")).split(";")
        for fstab_entry in otelcol_fstab.entries:
            if fstab_entry.owner not in endpoint_owners.keys():
                continue

            config_manager.config.add_component(
                Component.receiver,
                f"filelog/{fstab_entry.owner}-{fstab_entry.relative_target}/{self.unit.name}",
                _filelog_receiver_config(
                    include=[
                        f"{fstab_entry.target}/**"
                        if fstab_entry
                        else "/snap/opentelemetry-collector/current/shared-logs/**"
                    ],
                    exclude=path_exclusions,
                    exclude_older_than=exclude_older_than,
                    attributes={
                        "job": f"{fstab_entry.owner}-{fstab_entry.relative_target}",
                        "juju_application": endpoint_owners[fstab_entry.owner]["juju_application"],
                        "juju_unit": endpoint_owners[fstab_entry.owner]["juju_unit"],
                        "juju_charm": topology.charm_name,  # type: ignore
                        "juju_model": topology.model,
                        "juju_model_uuid": topology.model_uuid,
                        "snap_name": fstab_entry.owner,
                        "instance": socket.getfqdn(),
                    },
                ),
                pipelines=[f"logs/{self.unit.name}"],
            )
        ## COS Agent log files (specified by glob)
        # A subordinate only sees its own principal, so all entries share one topology.
        log_file_entries = cos_agent.include_log_files_with_topology
        log_file_globs = list(dict.fromkeys(glob for glob, _ in log_file_entries))
        if log_file_entries:
            principal = log_file_entries[0][1]
            config_manager.config.add_component(
                Component.receiver,
                f"filelog/cos-agent/{self.unit.name}",
                _filelog_receiver_config(
                    include=log_file_globs,
                    exclude_older_than=exclude_older_than,
                    exclude=path_exclusions,
                    attributes={
                        "job": "cos-agent-log-files",
                        "juju_application": principal.application,
                        "juju_unit": principal.unit,
                        "juju_model": principal.model,
                        "juju_model_uuid": principal.model_uuid,
                        "instance": socket.getfqdn(),
                    },
                ),
                pipelines=[f"logs/{self.unit.name}"],
            )
        ### Add /var/log scrape job
        # NOTE: var-log is an expensive receiver, avoid duplicating it with a unit identifier
        config_manager.config.add_component(
            Component.receiver,
            "filelog/var-log",
            _filelog_receiver_config(
                include=["/var/log/**/*log"],
                exclude_older_than=exclude_older_than,
                exclude=path_exclusions + log_file_globs,
                attributes={
                    "job": "opentelemetry-collector-var-log",
                    "juju_application": topology.application,
                    "juju_charm": topology.charm_name,
                    "juju_model": topology.model,
                    "juju_model_uuid": topology.model_uuid,
                    "instance": socket.getfqdn(),
                    # NOTE: juju_unit is omitted to avoid a unit identifier in the receiver name
                    # NOTE: No snap_name attribute is necessary as these logs are not from a snap
                },
            ),
            pipelines=[f"logs/{self.unit.name}"],
        )

        if self.unit.is_leader():
            integrations._add_alerts(
                alerts=cos_agent.logs_alerts,
                dest_path=self.charm_dir.absolute().joinpath(LOKI_RULES_DEST_PATH),
            )


        # External-config setup
        self.external_configs, self.external_secret_files = integrations.receive_external_configs(self)
        self._write_secrets_to_disk(self.external_secret_files)
        self._configure_external_configs(config_manager)

        # Profiling setup
        # cfr. https://github.com/open-telemetry/opentelemetry-collector/tree/main/featuregate
        feature_gates = None
        # TODO: it would be more efficient to always enable all feature gates we might potentially need,
        #  instead of conditionally enabling them depending on relations/config. That would save us a restart!
        #  However, opt-in feature gates are opt-in because they might be unstable and might be removed in the future,
        #  so it feels more safe to only enable them as necessary. We should carefully consider whether we're
        #  making the right choice in this tradeoff.
        if self._has_incoming_profiles:
            config_manager.add_profile_ingestion()
            integrations.receive_profiles(self, tls=is_tls_ready(), ports=port_map)
        if profiling_endpoints := integrations.send_profiles(self):
            config_manager.add_profile_forwarding(
                profiling_endpoints,
            )
        if self._has_incoming_profiles or profiling_endpoints:
            feature_gates = "service.profilesSupport"

        # Logs setup
        integrations.receive_loki_logs(self, tls=is_tls_ready(), ports=port_map)
        loki_endpoints = integrations.send_loki_logs(self)
        if self._has_incoming_logs_relation:
            config_manager.add_log_ingestion()
        config_manager.add_log_forwarding(loki_endpoints, insecure_skip_verify)

        # Metrics setup
        config_manager.add_self_scrape(
            identifier=topology.identifier,
            labels={
                "instance": f"{topology.identifier}_{topology.unit}",
                **topology_labels,
            },
        )
        # For now, the only incoming and outgoing metrics relations are remote-write/scrape
        metrics_consumer_jobs = integrations.scrape_metrics(self)
        # Write TLS certificates to disk and update job configurations
        try:
            self._ensure_directory(CERT_DIR)
            cert_paths = self._write_tls_certificates_to_disk(metrics_consumer_jobs)
            metrics_consumer_jobs = config_manager.update_jobs_with_cert_paths(
                metrics_consumer_jobs, cert_paths
            )
        except Exception as e:
            logger.warning(f"Certificate processing failed, continuing without certs: {e}")
            # Continue without certificate functionality
            pass
        config_manager.add_prometheus_scrape_jobs(metrics_consumer_jobs)

        if self._has_outgoing_metrics_relation:
            # This is conditional because otherwise remote_write.endpoints causes error on relation-broken
            remote_write_endpoints = integrations.send_remote_write(self)
            config_manager.add_remote_write(remote_write_endpoints)

        # OTLP setup
        # NOTE: this must run after the logs/metrics/cos-agent integrations above so that the
        # *_RULES_DEST_PATH directories contain the alert rules gathered from related applications
        # (e.g. postgresql). Otherwise those rules would be dropped from the OTLP databag.
        # See https://github.com/canonical/opentelemetry-collector-operator/issues/297
        otlp_endpoints = integrations.send_otlp(self)
        config_manager.add_otlp_forwarding(otlp_endpoints)

        # Dashboards setup
        ## COS Agent dashboards
        integrations._add_dashboards(
            dashboards=cos_agent.dashboards,
            dest_path=LocalPath(self.charm_dir.absolute().joinpath(DASHBOARDS_DEST_PATH)),
        )
        integrations.forward_dashboards(self)

        # GrafanaCloudIntegrator setup
        cloud_integrator_data = integrations.cloud_integrator(self)
        config_manager.add_cloud_integrator(
            username=cloud_integrator_data.username,
            password=cloud_integrator_data.password,
            prometheus_url=cloud_integrator_data.prometheus_url,
            loki_url=cloud_integrator_data.loki_url,
            tempo_url=cloud_integrator_data.tempo_url,
        )

        # Add debug exporters from Juju config
        config_manager.add_debug_exporters(
            cast(bool, self.config.get("debug_exporter_for_logs")),
            cast(bool, self.config.get("debug_exporter_for_metrics")),
            cast(bool, self.config.get("debug_exporter_for_traces")),
        )

        # Add custom processors from Juju config
        if custom_processors := cast(str, self.config.get("processors")):
            config_manager.add_custom_processors(custom_processors)

        # Memory limiter setup
        valid_mem_limit = self._configure_limits_processor(config_manager)

        # Push the config and deploy/update
        config_filename = f"{normalize_unit_name(self.unit.name)}.yaml"
        config_path = LocalPath(os.path.join(CONFIG_FOLDER, config_filename))
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(config_manager.config.build())

        # If the config file or any cert has changed, a change in the hash
        # will trigger a restart.
        # NOTE: The CA component is hashed from the files materialized on disk under
        # RECV_CA_CERT_FOLDER_PATH (after refresh_certs ran update-ca-certificates),
        # not from the relation data. This keeps the restart aligned with the bytes
        # the snap will actually load, so a newly trusted CA always forces a restart
        # even when the certificate_transfer handshake spans multiple hooks.
        hash_file = self.charm_dir.absolute() / "config_hash"
        old_hash = ""
        if hash_file.exists():
            old_hash = hash_file.read_text()
        current_hash = ",".join(
            [
                config_manager.config.hash,
                hash_ca_cert_dir(RECV_CA_CERT_FOLDER_PATH),
                server_cert_hash,
            ]
        )
        if current_hash != old_hash:
            for snap_name in SnapMap.snaps():
                self._restart_snap(self.snap(snap_name))
            hash_file.write_text(current_hash)

        # Set status
        if self._has_server_cert_relation and not is_tls_ready():
            # A tls relation to a CA was formed, but we didn't get the cert yet.
            self.snap("opentelemetry-collector").stop()
            self.unit.status = WaitingStatus("CSR sent; otelcol down while waiting for a cert")
            return

        if feature_gates:
            self.snap("opentelemetry-collector").set({"feature-gates": feature_gates})

        # Apply the model's proxy settings; a change restarts the snap via its
        # configure hook.
        # NOTE: the snap is shared by every collector unit on this machine, but the
        # proxy settings are model-wide, so co-located units observe the same values.
        # A proxy value rejected by the charm's or the snap's validation is not
        # applied, so the snap keeps its last good proxy settings; the unit reports
        # the problem in the status section below.
        proxy_config = self._proxy_snap_config
        proxy_error = _validate_proxy_config(proxy_config)
        if proxy_error:
            logger.error(proxy_error)
        else:
            proxy_error = self._sync_proxy_snap_config(
                self.snap("opentelemetry-collector"), proxy_config
            )

        # Start the otelcol snap in case it was stopped while waiting for certificates
        self.snap("opentelemetry-collector").start()

        for snap_name in SnapMap.snaps():
            snap_revision = SnapMap.get_revision(snap_name)
            revisions = SingletonSnapManager.get_revisions(snap_name)
            installed_revision = max(revisions) if revisions else None
            if snap_revision != installed_revision:
                logger.error(
                    f"Mismatching snap revisions for {snap_name}. "
                    f"The charm requested rev{snap_revision}, but a different app installed "
                    f"rev{installed_revision}. When multiple collector units require different "
                    "snap revisions, the newest one will be installed. "
                    "Please refresh this charm to a revision that uses the same snap as your "
                    "most-recently updated collector."
                )
                self.unit.status = BlockedStatus(f"Mismatching snap revisions for {snap_name}")
                return

        self._ensure_directory(NODE_EXPORTER_TEXTFILE_DIRECTORY)
        disabled_collectors, invalid_collectors = parse_node_exporter_disabled_collectors(
            cast(str, self.config.get("node_exporter_disabled_collectors", ""))
        )
        self._configure_node_exporter(port_map[Port.node_exporter.name], disabled_collectors)
        self.unit.status = ActiveStatus()

        if not valid_mem_limit:
            self.unit.status = BlockedStatus(
                "Invalid memory_limit_percentage config value: defaulting to 100, see debug-log"
            )

        if invalid_collectors:
            names = ", ".join(invalid_collectors)
            logger.warning(f"Ignoring invalid node-exporter collectors: {names}")
            self.unit.status = BlockedStatus(
                f"Invalid node-exporter collectors ignored: {names}. See debug-log"
            )
        # Invalid model proxy settings, or a proxy value the snap rejected
        if proxy_error:
            self.unit.status = BlockedStatus(proxy_error)

        # Mandatory relation pairs
        if missing_relations := _get_missing_mandatory_relations(self):
            self.unit.status = BlockedStatus(missing_relations)

        # Invalid alert rules
        if self._has_invalid_prometheus_alerts():
            self.unit.status = BlockedStatus("Invalid Prometheus alerts. See debug-log")

        # Invalid loki alert rules
        if self._has_invalid_loki_alerts():
            self.unit.status = BlockedStatus("Invalid Loki alerts. See debug-log")

        # Invalid scrape jobs
        if self._has_invalid_scrape_job():
            self.unit.status = BlockedStatus("Invalid scrape jobs. See debug-log")

        # Workload version
        self.unit.set_workload_version(self._otelcol_version or "")

    @property
    def _otelcol_version(self) -> Optional[str]:
        """Returns the otelcol workload version."""
        version_output = subprocess.run(
            ["/snap/opentelemetry-collector/current/bin/otelcol", "--version"],
            capture_output=True,
            text=True,
        ).stdout

        # Output looks like this:
        # otelcol version 0.130.1
        result = re.search(r"version (\d*\.\d*\.\d*)", version_output)
        if result is None:
            return result
        return result.group(1)

    def _register_snaps(self) -> None:
        """Reference-count this unit against every managed snap.

        Registering is idempotent and cheap (one empty file per snap), which is what makes it
        safe to call on every reconcile. Installing is neither, so it stays in `_install_snaps`.
        """
        manager = SingletonSnapManager(self.unit.name)
        for snap_name in SnapMap.snaps():
            manager.register(snap_name, SnapMap.get_revision(snap_name))

    def _install_snaps(self) -> None:
        # Register before installing, so a snap that only partially installs, or whose service
        # fails to start, is still reference counted for this unit.
        self._register_snaps()

        for snap_name in SnapMap.snaps():
            snap_revision = SnapMap.get_revision(snap_name)
            revisions = SingletonSnapManager.get_revisions(snap_name)
            if snap_revision >= (max(revisions) if revisions else 0):
                # Install the snap
                self.unit.status = MaintenanceStatus(f"Installing {snap_name} snap")
                install_snap(snap_name)
                # Start the snap
                self.unit.status = MaintenanceStatus(f"Starting {snap_name} snap")
                try:
                    self.snap(snap_name).start(enable=True)
                except snap.SnapError as e:
                    raise SnapServiceError(f"Failed to start {snap_name}") from e

    def _remove_snap(self, snap_name: str):
        """Attempt to remove the snap."""
        self.unit.status = MaintenanceStatus(f"Uninstalling {snap_name} snap")
        try:
            self.snap(snap_name).ensure(state=snap.SnapState.Absent)
            logger.info(f"{snap_name} snap was uninstalled")
        except (snap.SnapError, SnapSpecError) as e:
            # Log error but don't fail the remove hook - this is common in test environments
            logger.error(f"Failed to uninstall {snap_name} snap: {e}")
            # Don't raise the exception to avoid failing the remove hook

    def _remove_node_exporter(self):
        """Coordinate node-exporter snap removal."""
        manager = SingletonSnapManager(self.unit.name)
        snap_name = "node-exporter"
        manager.unregister_all_for_unit(snap_name)
        if not manager.is_used_by_other_units(snap_name):
            self._remove_snap(snap_name)

        self._remove_node_exporter_info_metric_file()

    def _remove_node_exporter_info_metric_file(self):
        """Remove the node-exporter info metrics file."""
        path = self._node_exporter_info_metric_file_path
        try:
            existed = path.exists()
            path.unlink(missing_ok=True)
            if existed:
                logger.debug(f"removed node-exporter info metric file: {path}")
        except OSError as e:
            # Emit warning and suppress error
            logger.warning(f"failed to remove node-exporter info metric file {path}: {e}")


    def _remove_opentelemetry_collector(self):
        """Coordinate opentelemetry-collector snap and config file removal."""
        manager = SingletonSnapManager(self.unit.name)
        snap_name = "opentelemetry-collector"
        manager.unregister_all_for_unit(snap_name)
        if manager.is_used_by_other_units(snap_name):
            config_filename = f"{normalize_unit_name(self.unit.name)}.yaml"
            config_path = LocalPath(os.path.join(CONFIG_FOLDER, config_filename))
            try:
                config_path.unlink()
                logger.info(f"removed the opentelemetry-collector config file: {config_path}")
            except OSError as e:
                logger.warning(f"Failed to remove config file {config_path}: {e}")

            try:
                self.snap("opentelemetry-collector").restart()
            except snap.SnapError as e:
                logger.warning(f"Failed to restart opentelemetry-collector snap: {e}")
        else:
            self._remove_snap(snap_name)
            try:
                shutil.rmtree(LocalPath(CONFIG_FOLDER))
                logger.info(f"removed the opentelemetry-collector config folder: {CONFIG_FOLDER}")
            except OSError as e:
                logger.warning(f"Failed to remove config folder {CONFIG_FOLDER}: {e}")

        # TODO: Luca if the snap is used by other units, we should probably `ensure`
        # that the max_revision is installed instead.

    def _configure_node_exporter(self, port: int, disabled_collectors: Set[str]):
        """Configure the node-exporter snap."""
        textfile_dir = f"textfile.directory={NODE_EXPORTER_TEXTFILE_DIRECTORY}"
        enabled_collectors = NODE_EXPORTER_MANAGED_COLLECTORS - disabled_collectors
        configs = {
            "collectors": " ".join(sorted({*enabled_collectors, textfile_dir})),
            "no-collectors": " ".join(sorted(disabled_collectors)),
            "web.listen-address": f":{port}",
        }
        ne_snap = self.snap("node-exporter")
        self._set_snap_configs_with_retry(ne_snap, configs)
        self._node_exporter_info_metric_file_path.write_text(self._info_metric)

    # We use tenacity because .set() performs a HTTP request to the snapd server which is not always ready
    @retry(stop=stop_after_attempt(5), wait=wait_fixed(5))
    def _set_snap_configs_with_retry(self, snap, configs: Mapping[str, snap.JSONAble]):
        snap.set(configs)  # type: ignore

    @property
    def _proxy_snap_config(self) -> Dict[str, str]:
        """Proxy settings for the collector, derived from the Juju model proxy settings.

        Juju exposes the model-level proxy settings (juju-http-proxy, juju-https-proxy,
        juju-no-proxy) to charms via the JUJU_CHARM_*_PROXY environment variables. When
        any proxy is set, local addresses are appended to no-proxy so that local scrapes
        and the internal telemetry exporter bypass the proxy.
        """
        proxies = {
            "https-proxy": os.environ.get("JUJU_CHARM_HTTPS_PROXY", ""),
            "http-proxy": os.environ.get("JUJU_CHARM_HTTP_PROXY", ""),
            "no-proxy": os.environ.get("JUJU_CHARM_NO_PROXY", ""),
        }
        if any(proxies.values()):
            local_addresses = ["localhost", "127.0.0.1", "::1", "0.0.0.0", socket.getfqdn()]
            entries = [entry for entry in proxies["no-proxy"].split(",") if entry]
            proxies["no-proxy"] = ",".join(dict.fromkeys(entries + local_addresses))
        return proxies

    def _sync_proxy_snap_config(
        self, snap: snap.Snap, config: Mapping[str, str]
    ) -> Optional[str]:
        """Apply the model's proxy settings to the snap, only when they changed.

        Every `snap set` runs the snap's configure hook, which restarts the
        collector, so unchanged values must not be written again.

        Returns:
            An error message if the settings could not be applied, else None. A
            failure leaves the previously applied proxy settings in place: snapd
            discards the whole configuration change when the hook fails.
        """
        current = snap.get(None, typed=True)
        if config == {key: str(current.get(key) or "") for key in config}:
            return None
        logger.info("applying the model proxy settings to the opentelemetry-collector snap")
        try:
            self._set_proxy_snap_configs_with_retry(snap, config)
        except SnapError as e:
            # A failed snapd change (e.g. a configure-hook rejection) rolls back
            # the configuration. A timeout leaves the outcome unknown and must
            # propagate so Juju can retry the hook.
            # SnapAPIError is deliberately not caught: snapd being unreachable is
            # not a settings problem, and a hook retry is the right recovery.
            message = (
                "Failed to apply the model proxy settings; "
                "keeping the previously applied ones. See debug-log"
            )
            logger.error(f"{message}: {e}")
            return message
        return None

    # We use tenacity because .set() performs a HTTP request to the snapd server
    # which is not always ready. Only those API errors are retried: a failed or
    # timed-out snapd change (SnapError, TimeoutError) would fail the same way
    # again. reraise surfaces the original exception instead of a RetryError.
    @retry(
        retry=retry_if_exception_type(SnapAPIError),
        stop=stop_after_attempt(5),
        wait=wait_fixed(5),
        reraise=True,
    )
    def _set_proxy_snap_configs_with_retry(self, snap: snap.Snap, config: Mapping[str, str]) -> None:
        # A JSON null clears the option, so the whole proxy configuration is one
        # snapd change and the snap's configure hook restarts the collector once
        typed_config: Dict[str, JSONAble] = {key: value or None for key, value in config.items()}
        snap.set(typed_config, typed=True)

    # We use tenacity because .restart() might rarely fail due to some timing issues with snapd
    @retry(stop=stop_after_attempt(5), wait=wait_fixed(5))
    def _restart_snap(self, snap: snap.Snap):
        """Restart the snap."""
        snap.restart()

    def snap(self, snap_name: str) -> snap.Snap:
        """Return the snap object for the given snap.

        This method provides lazy initialization of snap objects, avoiding unnecessary
        calls to snapd until they're actually needed.
        """
        return snap.SnapCache()[snap_name]

    def _ensure_directory(self, path: str) -> None:
        directory = LocalPath(path)
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o755)

    def _remove_external_configs_secrets_dir(self) -> None:
        directory = LocalPath(EXTERNAL_CONFIG_SECRETS_DIR)
        if not directory.exists():
            return

        try:
            shutil.rmtree(directory)
        except OSError as e:
            logger.warning("failed to remove external config secrets dir %s: %s", directory, e)

    def _write_tls_certificates_to_disk(
        self, scrape_jobs: List[Dict]
    ) -> Dict[str, Dict[str, str]]:
        """Write TLS certificates from jobs to disk and return job name to cert type to file path.

        Certificates may arrive inline in a job's tls_config under the file spelling
        (`ca_file`, `key_file`, `cert_file`) or the content spelling (`ca`, `key`,
        `cert`); both are accepted. Valid PEM material is written to a unit-specific
        subdirectory within CERT_DIR, and the returned paths are meant to replace the
        inline content in the scrape job config.

        File-spelling keys whose material could not be written to disk (a failed
        write, or malformed PEM) are dropped from the job's tls_config: inline PEM
        where a path is required prevents the Prometheus receiver from loading the
        configuration. The content spelling is left as-is, since it carries PEM
        natively.

        Args:
            scrape_jobs: List of scrape job dictionaries from MetricsEndpointConsumer

        Returns:
            Dictionary mapping job names to dicts of cert type -> file path. Jobs
            without valid inline PEM material are omitted.
        """
        cert_paths = {}

        # Create unit-specific certificate directory
        unit_identifier = self.unit.name.replace("/", "_")
        cert_dir = Path(CERT_DIR) / unit_identifier
        cert_dir.mkdir(parents=True, exist_ok=True)
        cert_dir.chmod(0o755)

        # Prometheus accepts both the inline (`ca`) and the file (`ca_file`) spelling
        specs = (
            ("ca", ("ca_file", "ca"), validate_cert, 0o644),
            ("key", ("key_file", "key"), validate_private_key, 0o600),
            ("cert", ("cert_file", "cert"), validate_cert, 0o644),
        )

        for job in scrape_jobs:
            tls_config = job.get("tls_config", {})
            job_name = job.get("job_name", "default")
            # Keep the file name readable, but suffix it with a hash of the original job
            # name: distinct names that sanitize to the same string (e.g. "job-1" and
            # "job/1") must not overwrite each other's credentials.
            safe_job_name = f"{job_name.replace('/', '_').replace(' ', '_')}_{sha256(job_name)[:8]}"
            job_cert_paths = {}

            for kind, tls_keys, validate, permissions in specs:
                content = next((tls_config[key] for key in tls_keys if tls_config.get(key)), None)
                if not content or "-----BEGIN" not in content:
                    continue
                if not validate(content):
                    logger.warning(f"Ignoring malformed PEM {kind} for job '{job_name}'")
                    continue
                cert_path = cert_dir / f"otel_{safe_job_name}_{kind}.pem"

                try:
                    with os.fdopen(
                        os.open(cert_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, permissions),
                        "w",
                    ) as cert_file:
                        os.fchmod(cert_file.fileno(), permissions)
                        cert_file.write(content)
                    job_cert_paths[kind] = str(cert_path)
                    logger.debug(f"{kind} for job '{job_name}' written to {cert_path}")
                except (OSError, PermissionError) as e:
                    logger.error(f"Failed to write {kind} for job '{job_name}': {e}")

            # Client material is only usable as a pair: a lone cert_file or
            # key_file makes the receiver reject the whole configuration.
            if ("key" in job_cert_paths) != ("cert" in job_cert_paths):
                orphaned = "key" if "key" in job_cert_paths else "cert"
                job_cert_paths.pop(orphaned)
                logger.warning(
                    f"Dropping the written {orphaned} for job '{job_name}': its "
                    "counterpart could not be written to disk, and the receiver "
                    "rejects a certificate without a key (and vice versa)"
                )

            # The file-spelling keys require a path: inline PEM there makes the
            # Prometheus receiver reject the whole configuration, so the material
            # that could not be written to disk is dropped from the job instead.
            # The content spelling carries PEM natively and is left as-is.
            for kind, (file_key, _), _, _ in specs:
                if kind in job_cert_paths:
                    continue
                inline = tls_config.get(file_key)
                if inline and "-----BEGIN" in inline:
                    tls_config.pop(file_key)
                    logger.warning(
                        f"Dropping inline {file_key} for job '{job_name}': it could not "
                        "be written to disk and the Prometheus receiver requires a path"
                    )

            if job_cert_paths:
                cert_paths[job_name] = job_cert_paths

        return cert_paths

    def _write_secrets_to_disk(self, external_secret_files: dict[str, str]) -> None:
        if not external_secret_files:
            self._remove_external_configs_secrets_dir()
            return
        self._ensure_directory(EXTERNAL_CONFIG_SECRETS_DIR)
        for filepath, secret in external_secret_files.items():
            filepath = LocalPath(filepath)
            filepath.parent.mkdir(parents=True, exist_ok=True)
            filepath.write_text(secret, mode=0o644)
            logger.debug("secret written to %s", filepath)

    def _configure_external_configs(self, config_manager: ConfigManager):
        config_manager.add_external_configs(self.external_configs)

    def _clamp_memory_limit(self, config_value: int) -> int:
        """Default the memory limit percentage to 100 if input is not in [0, 100]."""
        if config_value < 0 or config_value > 100:
            logger.warning(
                "Invalid memory_limit_percentage charm config option, must be in the range [0, 100]."
            )
            return 100
        return config_value

    def _configure_limits_processor(self, config_manager: ConfigManager) -> bool:
        """Configure the memory limiter processor.

        Returns:
            True if the config value was valid, False otherwise.
        """
        raw_limit = cast(int, self.config.get("memory_limit_percentage"))
        limit = self._clamp_memory_limit(raw_limit)
        config_manager.add_memory_limiter_processor(limit)
        return raw_limit == limit

    def _cleanup_certificates_on_remove(self):
        """Clean up certificates during charm removal.

        This method removes the unit-specific certificate directory and all its contents
        when the charm is being removed. Each unit has its own subdirectory, so this
        operation is safe and won't affect other otelcol instances.
        """
        unit_identifier = self.unit.name.replace("/", "_")
        unit_cert_dir = Path(CERT_DIR) / unit_identifier

        if not unit_cert_dir.exists():
            logger.debug(
                f"Unit certificate directory {unit_cert_dir} does not exist, nothing to clean up"
            )
            return

        try:
            # Remove the entire unit directory and all its contents
            shutil.rmtree(unit_cert_dir)
            logger.info(f"Removed unit certificate directory: {unit_cert_dir}")
        except OSError as e:
            logger.warning(f"Failed to remove unit certificate directory {unit_cert_dir}: {e}")

        # Try to remove the parent directory if it's empty
        try:
            parent_dir = Path(CERT_DIR)
            if parent_dir.exists() and not any(parent_dir.iterdir()):
                parent_dir.rmdir()
                logger.info("Removed empty parent certificate directory")
        except OSError as e:
            logger.warning(f"Failed to remove parent certificate directory: {e}")

    @property
    def _has_incoming_logs_relation(self) -> bool:
        return any(self.model.relations.get("receive-loki-logs", []))

    @property
    def _has_incoming_traces_relation(self) -> bool:
        return any(self.model.relations.get("receive-traces", []))

    @property
    def _has_incoming_profiles(self) -> bool:
        return any(self.model.relations.get("receive-profiles", []))

    @property
    def _has_outgoing_metrics_relation(self) -> bool:
        return any(self.model.relations.get("send-remote-write", []))

    @property
    def _has_server_cert_relation(self) -> bool:
        return any(self.model.relations.get("receive-server-cert", []))

    def _has_invalid_loki_alerts(self) -> bool:
        """Check if any receive-loki-logs relation reported invalid alert rules."""
        return self.loki_provider.has_invalid_alert_rules()

    def _has_invalid_prometheus_alerts(self) -> bool:
        """Check if any metrics-endpoint relation reported invalid alert rules."""
        return self.metrics_consumer.has_invalid_alert_rules()

    def _has_invalid_scrape_job(self) -> bool:
        """Check if any metrics-endpoint relation reported invalid scrape jobs."""
        return self.metrics_consumer.has_invalid_scrape_jobs()

    @property
    def _node_exporter_info_metric_file_path(self) -> LocalPath:
        """Avoid duplicating node exporter metrics per principal unit.

        Accomplished by enabling the textfile collector and "scraping" metrics from a text file generated by this charm for every cos_agent relation.
        """
        return LocalPath(NODE_EXPORTER_TEXTFILE_DIRECTORY) / f"{self.unit.name.replace('/','_')}.prom"

    @property
    def _related_unit_pairs(self) -> list[tuple[str, str]]:
        """Return (unit_name, app_name) for all units related via cos-agent or juju-info.

        Returns an empty list if no units are currently related (e.g. during relation-departed
        before the subordinate unit is removed).
        """
        return sorted(
            {
                (unit.name, unit.app.name)
                for rel_name in ("cos-agent", "juju-info")
                for rel in self.model.relations.get(rel_name, [])
                for unit in rel.units
            }
        )

    @property
    def _info_metric(self) -> str:
        otelcol_unit = self.unit.name
        otelcol_app = self.app.name

        lines = [
            "# HELP otelcol_subordinate_charm_info Subordinate charm information",
            "# TYPE otelcol_subordinate_charm_info gauge",
        ]
        for related_unit, related_app in self._related_unit_pairs:
            lines.append(
                f'otelcol_subordinate_charm_info{{otelcol_app="{otelcol_app}", otelcol_unit="{otelcol_unit}", related_app="{related_app}", related_unit="{related_unit}"}} 1'
            )
        return "\n".join(lines) + "\n"


if __name__ == "__main__":  # pragma: nocover
    ops.main(OpenTelemetryCollectorCharm)
