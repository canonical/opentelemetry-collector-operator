"""Helper module to build the configuration for OpenTelemetry Collector."""

import logging
from typing import Any, Dict, List, Optional

import yaml

from config_builder import Component, ConfigBuilder, Port, build_port_map
from constants import CUSTOM_COMPONENT_ID, FILE_STORAGE_DIRECTORY
from integrations import ProfilingEndpoint
from charmlibs.interfaces.otlp import OtlpEndpoint
from charms.tempo_coordinator_k8s.v0.tracing import ReceiverProtocol
from utils import total_memory_mib

logger = logging.getLogger(__name__)


def tail_sampling_config(
    tracing_sampling_rate_charm: float,
    tracing_sampling_rate_workload: float,
    tracing_sampling_rate_error: float,
) -> Dict[str, Any]:
    """Generate configuration for the tail sampling processor.

    This function creates a configuration dictionary for the tail sampling processor
    that implements a multi-policy sampling strategy:
    - Error traces: Samples a configurable percentage of traces with ERROR status
    - Charm traces: Samples traces from charm services based on a configurable rate
    - Workload traces: Samples traces from non-charm workloads based on a configurable rate

    Args:
        tracing_sampling_rate_charm: Sampling rate (0-100) for charm-originated traces
        tracing_sampling_rate_workload: Sampling rate (0-100) for workload traces
        tracing_sampling_rate_error: Sampling rate (0-100) for error traces

    Returns:
        Dict[str, Any]: A dictionary containing the tail sampling configuration
                      in the format expected by the OpenTelemetry Collector.

    Note:
        The tail sampling processor evaluates each policy in order, and a trace
        will be sampled if it matches any of the policies. The error policy
        takes precedence over the others.
        See the description of tail sampling processor for the full decision tree:
        https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/processor/tailsamplingprocessor
    """
    return yaml.safe_load(
        f"""
        policies:
          - name: error-traces-policy
            type: and
            and:
              and_sub_policy:
                # status_code processor is using span_status property of spans within a trace
                # see https://opentelemetry.io/docs/concepts/signals/traces/#span-status for reference
                - name: trace-status-policy
                  type: status_code
                  status_code:
                    status_codes:
                    - ERROR
                - name: probabilistic-policy
                  type: probabilistic
                  probabilistic:
                    sampling_percentage: {tracing_sampling_rate_error}
          - name: charm-traces-policy
            type: and
            and:
              and_sub_policy:
                - name: service-name-policy
                  type: string_attribute
                  string_attribute:
                    key: service.name
                    values:
                    - ".+-charm"
                    enabled_regex_matching: true
                - name: probabilistic-policy
                  type: probabilistic
                  probabilistic:
                    sampling_percentage: {tracing_sampling_rate_charm}
          # Charms traced with ops[tracing] set the "charm" resource attribute and use the app
          # name as service.name, without the "-charm" suffix that the charm_tracing library adds
          - name: ops-charm-traces-policy
            type: and
            and:
              and_sub_policy:
                - name: charm-attribute-policy
                  type: string_attribute
                  string_attribute:
                    key: charm
                    values:
                    - ".+"
                    enabled_regex_matching: true
                - name: probabilistic-policy
                  type: probabilistic
                  probabilistic:
                    sampling_percentage: {tracing_sampling_rate_charm}
          # NOTE: this is the exact inverse match of the charm tracing policies
          - name: workload-traces-policy
            type: and
            and:
              and_sub_policy:
                - name: service-name-policy
                  type: string_attribute
                  string_attribute:
                    key: service.name
                    values:
                    - ".+-charm"
                    enabled_regex_matching: true
                    invert_match: true
                - name: charm-attribute-policy
                  type: string_attribute
                  string_attribute:
                    key: charm
                    values:
                    - ".+"
                    enabled_regex_matching: true
                    invert_match: true
                - name: probabilistic-policy
                  type: probabilistic
                  probabilistic:
                    sampling_percentage: {tracing_sampling_rate_workload}
        """
    )


class ConfigManager:
    """High-level configuration manager for OpenTelemetry Collector.

    This class provides a simplified interface for configuring the OpenTelemetry
    Collector by abstracting away the low-level details of the configuration format.
    It builds on top of the ConfigBuilder class to provide feature-oriented
    methods for common configuration scenarios.
    """

    def __init__(
        self,
        unit_name: str,
        hostname: str,
        global_scrape_interval: str,
        global_scrape_timeout: str,
        receiver_tls: bool = False,
        insecure_skip_verify: bool = False,
        queue_size: int = 1000,
        max_elapsed_time_min: int = 5,
        ports: Optional[Dict[str, int]] = None,
        internal_host: str = "localhost",
        topology_labels: Optional[Dict[str, str]] = None,
    ):
        """Generate a default OpenTelemetry collector ConfigManager.

        The base configuration is our opinionated default.

        Args:
            unit_name: the name of the unit
            hostname: instance ID of the machine hosting this charm e.g. juju 264c76-19
            global_scrape_interval: set a global scrape interval for all prometheus receivers on build
            global_scrape_timeout: set a global scrape timeout for all prometheus receivers on build
            receiver_tls: whether to inject TLS config in all receivers on build
            insecure_skip_verify: value for `insecure_skip_verify` in all exporters
            queue_size: size of the sending queue for exporters
            max_elapsed_time_min: maximum elapsed time for retrying failed requests in minutes
            ports: port map produced by build_port_map(); if None the enum defaults are used
            internal_host: FQDN of the unit, used as OTLP self-export endpoint for TLS SAN matching
            topology_labels: Juju topology labels for Loki resource attribution
        """
        self._unit_name = unit_name
        self._hostname = hostname
        self._insecure_skip_verify = insecure_skip_verify
        self._queue_size = queue_size
        self._max_elapsed_time_min = max_elapsed_time_min
        self._ports: Dict[str, int] = ports if ports is not None else build_port_map()
        self.config = ConfigBuilder(
            unit_name=self._unit_name,
            hostname=self._hostname,
            global_scrape_interval=global_scrape_interval,
            global_scrape_timeout=global_scrape_timeout,
            receiver_tls=receiver_tls,
            exporter_skip_verify=insecure_skip_verify,
            ports=self._ports,
            internal_host=internal_host,
            topology_labels=topology_labels,
        )
        self.config.add_default_config()
        self.config.add_extension("file_storage", {"directory": FILE_STORAGE_DIRECTORY})

    def _port(self, port: Port) -> int:
        """Return the effective port number for the given Port, respecting any overrides."""
        return self._ports[port.name]

    @property
    def sending_queue_config(self) -> Dict[str, Any]:
        """Return the default sending queue configuration."""
        return {
            "sending_queue": {
                "enabled": True,
                "queue_size": self._queue_size,
                "storage": "file_storage",
            },
            "retry_on_failure": {
                "max_elapsed_time": f"{self._max_elapsed_time_min}m",
            },
        }

    @property
    def remote_write_queue_config(self) -> Dict[str, Any]:
        """Return the queue and retry configuration for prometheusremotewrite exporters.

        The prometheusremotewrite exporter does not support the standard ``sending_queue``
        configuration block. Instead it exposes ``remote_write_queue`` for queue control
        and inherits ``retry_on_failure`` from the exporterhelper.

        See Also:
            https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/exporter/prometheusremotewriteexporter/README.md
        """
        return {
            "remote_write_queue": {
                "enabled": True,
                "queue_size": self._queue_size,
            },
            "retry_on_failure": {
                "max_elapsed_time": f"{self._max_elapsed_time_min}m",
            },
        }

    @property
    def prometheus_remotewrite_wal_config(self) -> Dict[str, Any]:
        """Return the default WAL configuration for Prometheus remote write.

        FIXME The WAL config is broken upstream, so we remove it until this is fixed:
        https://github.com/canonical/opentelemetry-collector-k8s-operator/issues/105
        """
        return {}

    def add_log_ingestion(self) -> None:
        """Configure the collector to receive logs via Loki protocol.

        This method sets up the Loki receiver to accept log entries from sources
        like Promtail. The receiver will be available on the port specified by
        `Port.loki_http` and will be added to the 'logs' pipeline.

        See Also:
            https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/lokireceiver
        """
        self.config.add_component(
            Component.receiver,
            # Receivers that bind to ports need to have the same name across different units of Otelcol on the same machine
            # so that the binary can deduplicate them.
            # We'll rely on the LXC instance ID to set the common name.
            f"loki/receive-loki-logs/{self._hostname}",
            {
                "protocols": {
                    "http": {
                        "endpoint": f"0.0.0.0:{self._port(Port.loki_http)}",
                    },
                },
                "use_incoming_timestamp": True,
            },
            pipelines=[f"logs/{self._unit_name}"],
        )

    def add_log_forwarding(self, endpoints: List[dict], insecure_skip_verify: bool) -> None:
        """Configure log forwarding to one or more Loki endpoints.

        This method sets up the Loki exporter to forward logs to the specified
        endpoints. It also configures appropriate processors to format the logs
        and extract relevant attributes as Loki labels.

        The LogRecord format is controlled with the `loki.format` hint.

        The Loki exporter converts OTLP resource and log attributes into Loki labels, which are indexed.
        Configuring hints (e.g. `loki.attribute.labels`) specifies which attributes should be placed as labels.
        The hints are themselves attributes and will be ignored when exporting to Loki.

        See Also:
            https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/v0.122.0/exporter/lokiexporter
        """
        for idx, endpoint in enumerate(endpoints):
            self.config.add_component(
                Component.exporter,
                f"loki/send-loki-logs/{idx}",
                {
                    "endpoint": endpoint["url"],
                    "default_labels_enabled": {"exporter": False, "job": True},
                    "tls": {"insecure_skip_verify": insecure_skip_verify},
                    **self.sending_queue_config,
                },
                pipelines=[f"logs/{self._unit_name}"],
            )
        # TODO: Luca: this was gated by having outgoing logs. Do we need that?
        self.config.add_component(
            Component.processor,
            "resource/send-loki-logs",
            {
                "attributes": [
                    {
                        "action": "insert",
                        "key": "loki.format",
                        "value": "raw",  # logfmt, json, raw
                    },
                ]
            },
            pipelines=[f"logs/{self._unit_name}"],
        )
        self.config.add_component(
            Component.processor,
            "attributes/send-loki-logs",
            {
                "actions": [
                    {
                        "action": "upsert",
                        "key": "loki.attribute.labels",
                        # These labels are set in `_scrape_configs` of the `v1.loki_push_api` lib
                        "value": "container, job, filename, juju_application, juju_charm, juju_model, juju_model_uuid, juju_unit, snap_name, path, instance",
                    },
                ]
            },
            pipelines=[f"logs/{self._unit_name}"],
        )

    def add_profile_ingestion(self):
        """Configure ingesting profiles."""
        self.config.add_component(
            Component.receiver,
            f"otlp/{self._hostname}",
            {
                "protocols": {
                    "http": {"endpoint": f"0.0.0.0:{self._port(Port.otlp_http)}"},
                    "grpc": {"endpoint": f"0.0.0.0:{self._port(Port.otlp_grpc)}"},
                },
            },
            pipelines=["profiles"],
        )

    def add_profile_forwarding(self, endpoints: List[ProfilingEndpoint]):
        """Configure forwarding profiles to a profiling backend (Pyroscope)."""
        # if we don't do this, and there is no relation on receive-profiles, otelcol will complain
        # that there are no receivers configured for this exporter.
        self.add_profile_ingestion()

        for idx, endpoint in enumerate(endpoints):
            self.config.add_component(
                Component.exporter,
                # first component of this ID is the exporter type
                f"otlp/profiling/{idx}",
                {
                    "endpoint": endpoint.endpoint,
                    # we need `insecure` as well as `insecure_skip_verify` because the endpoint
                    # we're receiving from pyroscope is a grpc one and has no scheme prefix, and
                    # the client defaults to https and fails to handshake unless we set `insecure=False`.
                    "tls": {
                        "insecure": endpoint.insecure,
                        "insecure_skip_verify": self._insecure_skip_verify,
                    },
                    **self.sending_queue_config,
                },
                pipelines=["profiles"],
            )

    def add_self_scrape(self, identifier: str, labels: Dict) -> None:
        """Configure the collector to scrape its own metrics.

        This sets up a Prometheus receiver that scrapes the collector's own
        metrics endpoint and enriches the metrics with the provided labels.

        Args:
            identifier: Unique JujuTopology identifier for this collector instance,
                      used in the job name
            labels: Dictionary of labels to attach to all scraped metrics.

        See Also:
            https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/prometheusreceiver
        """
        self.config.add_component(
            Component.receiver,
            f"prometheus/self-monitoring/{self._unit_name}",
            {
                "config": {
                    "scrape_configs": [
                        {
                            # This job name is overwritten with "otelcol" when remote-writing
                            "job_name": f"juju_{identifier}_self-monitoring",
                            "scrape_interval": "60s",
                            "static_configs": [
                                {
                                    "targets": [f"0.0.0.0:{self._port(Port.metrics)}"],
                                    "labels": labels,
                                }
                            ],
                        }
                    ]
                }
            },
            pipelines=[f"metrics/{self._unit_name}"],
        )

    def add_prometheus_scrape_jobs(self, jobs: List[Dict]):
        """Add Prometheus scrape configurations to the collector.

        This method updates the Prometheus receiver configuration with the
        provided scrape jobs. Each job should be a dictionary following the
        Prometheus scrape configuration format.

        Args:
            jobs: List of Prometheus scrape job configurations. Each job should
                 be a dictionary that matches the Prometheus scrape_config format.

        Note:
            The scrape jobs will be added to the Prometheus receiver configuration
            with TLS verification settings inherited from the ConfigManager instance.
        """
        if not jobs:
            return
        for scrape_job in jobs:
            # Otelcol acts as a client and scrapes the metrics-generating server, so we enable
            # toggling of skipping the validation of the server certificate
            if "tls_config" not in scrape_job:
                scrape_job["tls_config"] = {}
            scrape_job["tls_config"]["insecure_skip_verify"] = self._insecure_skip_verify

        self.config.add_component(
            Component.receiver,
            f"prometheus/metrics-endpoint/{self._unit_name}",
            config={"config": {"scrape_configs": jobs}},
            pipelines=[f"metrics/{self._unit_name}"],
        )

    def add_remote_write(self, endpoints: List[Dict[str, str]]):
        """Configure forwarding alert rules to prometheus/mimir via remote-write."""
        # https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/exporter/prometheusremotewriteexporter
        for idx, endpoint in enumerate(endpoints):
            self.config.add_component(
                Component.exporter,
                f"prometheusremotewrite/send-remote-write/{idx}",
                {
                    "endpoint": endpoint["url"],
                    "tls": {"insecure_skip_verify": self._insecure_skip_verify},
                    "add_metric_suffixes": False,
                    **self.prometheus_remotewrite_wal_config,
                    **self.remote_write_queue_config,
                },
                pipelines=[f"metrics/{self._unit_name}"],
            )

    def add_otlp_forwarding(self, relation_map: Dict[int, OtlpEndpoint]):
        """Configure sending OTLP telemetry to an OTLP endpoint.

        There are 2 different OTLP exporters for their respective protocols: gRPC and HTTP. If a
        gRPC endpoint is provided, it is preferred over the HTTP equivalent.

        Telemetry is sent to all pipelines since OTLP supports all and its computationally
        inexpensive unless a receiver is connected and receiving telemetry.

        Args:
            relation_map: a mapping of relation ID to a mapping of unit name to OtlpEndpoint
        """
        # https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/otlpexporter
        # https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/otlphttpexporter

        if not relation_map:
            return

        # Exporter config
        for rel_id, otlp_endpoint in relation_map.items():
            tls_config: Dict[str, Any] = {
                "insecure": otlp_endpoint.insecure,
                "insecure_skip_verify": self._insecure_skip_verify,
            }
            exporter_type = "otlp" if otlp_endpoint.protocol == "grpc" else "otlphttp"
            self.config.add_component(
                Component.exporter,
                f"{exporter_type}/rel-{rel_id}/{self._unit_name}",
                {
                    "endpoint": otlp_endpoint.endpoint,
                    "tls": tls_config,
                    **self.sending_queue_config,
                },
                pipelines=[f"{_type}/{self._unit_name}" for _type in otlp_endpoint.telemetries],
            )

    def add_traces_ingestion(
        self,
        requested_tracing_protocols: List[ReceiverProtocol],
    ) -> None:
        """Configure trace ingestion for supported protocols.

        Sets up the appropriate receivers based on the requested tracing protocols.
        The supported protocols are:
        - otlp: For traces in OpenTelemetry Protocol format (always enabled)
        - zipkin: For traces in Zipkin format
        - jaeger_grpc: For traces in Jaeger gRPC format
        - jaeger_thrift_http: For traces in Jaeger Thrift over HTTP format

        Args:
            requested_tracing_protocols: List of protocol names to enable.
                                      If empty, a warning will be logged.

        Note:
            The receivers will be added to the 'traces' pipeline.
        """
        if not requested_tracing_protocols:
            logger.warning("No tempo receivers enabled: otel-collector cannot ingest traces.")
            return

        if "zipkin" in requested_tracing_protocols:
            self.config.add_component(
                Component.receiver,
                f"zipkin/receive-traces/{self._unit_name}",
                {"endpoint": f"0.0.0.0:{self._port(Port.zipkin)}"},
                pipelines=[f"traces/{self._unit_name}"],
            )
        if (
            "jaeger_grpc" in requested_tracing_protocols
            or "jaeger_thrift_http" in requested_tracing_protocols
        ):
            jaeger_config = {"protocols": {}}
            if "jaeger_grpc" in requested_tracing_protocols:
                jaeger_config["protocols"].update(
                    {"grpc": {"endpoint": f"0.0.0.0:{self._port(Port.jaeger_grpc)}"}}
                )
            if "jaeger_thrift_http" in requested_tracing_protocols:
                jaeger_config["protocols"].update(
                    {"thrift_http": {"endpoint": f"0.0.0.0:{self._port(Port.jaeger_thrift_http)}"}}
                )
            self.config.add_component(
                Component.receiver,
                f"jaeger/receive-traces/{self._unit_name}",
                jaeger_config,
                pipelines=[f"traces/{self._unit_name}"],
            )

    def add_traces_processing(
        self,
        sampling_rate_charm: float,
        sampling_rate_workload: float,
        sampling_rate_error: float,
    ) -> None:
        """Configure trace sampling and processing.

        Sets up the tail sampling processor with different sampling rates for:
        - Error traces
        - Traces from the charm
        - Traces from the workload

        Args:
            sampling_rate_charm: Sampling rate (0-100) for charm-originated traces
            sampling_rate_workload: Sampling rate (0-100) for workload traces
            sampling_rate_error: Sampling rate (0-100) for error traces

        Note:
            Error traces are identified by their status code. Charm traces are identified by
            the 'charm' resource attribute (set by ops[tracing]) or by a 'service.name' of the
            form '<app>-charm' (set by the charm_tracing library). All other traces are
            workload traces.
        """
        self.config.add_component(
            Component.processor,
            "tail_sampling",
            tail_sampling_config(
                tracing_sampling_rate_charm=sampling_rate_charm,
                tracing_sampling_rate_workload=sampling_rate_workload,
                tracing_sampling_rate_error=sampling_rate_error,
            ),
            pipelines=[f"traces/{self._unit_name}"],
        )

    def add_traces_forwarding(self, endpoint: str, identifier: int) -> None:
        """Configure trace forwarding to a Tempo endpoint.

        Sets up an OTLP HTTP exporter to forward traces to the specified endpoint.
        Each call must use a unique identifier so that multiple Tempo backends can
        be wired into the traces pipeline simultaneously.

        Args:
            endpoint: The URL of the Tempo endpoint to forward traces to.
            identifier: The relation ID used to namespace the exporter name.
                The exporter will be named ``otlphttp/rel-{identifier}/send-traces``.
        """
        self.config.add_component(
            Component.exporter,
            f"otlphttp/rel-{identifier}/send-traces",
            {
                "endpoint": endpoint,
                **self.sending_queue_config,
            },
            pipelines=[f"traces/{self._unit_name}"],
        )

    def add_cloud_integrator(
        self,
        username: Optional[str],
        password: Optional[str],
        prometheus_url: Optional[str],
        loki_url: Optional[str],
        tempo_url: Optional[str],
    ) -> None:
        """Configure forwarding telemetry to the endpoints provided by a cloud-integrator charm.

        Args:
            username: Username for basic authentication (if required)
            password: Password for basic authentication (if required)
            prometheus_url: URL for forwarding metrics (e.g., Prometheus remote write)
            loki_url: URL for forwarding logs to Loki
            tempo_url: URL for forwarding traces to Tempo

        Note:
            If both username and password are provided, they will be used for
            basic authentication with all configured endpoints. The TLS settings
            (including insecure_skip_verify) will be inherited from the ConfigManager.
        """
        exporter_auth_config = {}
        if username and password:
            self.config.add_extension(
                "basicauth/cloud-integrator",
                {
                    "client_auth": {
                        "username": username,
                        "password": password,
                    }
                },
            )
            exporter_auth_config = {"auth": {"authenticator": "basicauth/cloud-integrator"}}
        if prometheus_url:
            self.config.add_component(
                Component.exporter,
                "prometheusremotewrite/cloud-config",
                {
                    "endpoint": prometheus_url,
                    "tls": {"insecure_skip_verify": self._insecure_skip_verify},
                    **exporter_auth_config,
                    **self.prometheus_remotewrite_wal_config,
                    **self.remote_write_queue_config,
                },
                pipelines=[f"metrics/{self._unit_name}"],
            )
        if loki_url:
            self.config.add_component(
                Component.exporter,
                "loki/cloud-config",
                {
                    "endpoint": loki_url,
                    "tls": {"insecure_skip_verify": self._insecure_skip_verify},
                    "default_labels_enabled": {"exporter": False, "job": True},
                    "headers": {"Content-Encoding": "snappy"},  # TODO: check if this is needed
                    **exporter_auth_config,
                    **self.sending_queue_config,
                },
                pipelines=[f"logs/{self._unit_name}"],
            )
        if tempo_url:
            self.config.add_component(
                Component.exporter,
                "otlphttp/cloud-config",
                {
                    "endpoint": tempo_url,
                    "tls": {"insecure_skip_verify": self._insecure_skip_verify},
                    **exporter_auth_config,
                    **self.sending_queue_config,
                },
                pipelines=[f"traces/{self._unit_name}"],
            )

    def add_custom_processors(self, processors_raw: str) -> None:
        """Add custom processors from Juju configuration.

        This method parses the 'processors' configuration option and adds it to
        the OpenTelemetry Collector configuration.
        """
        for processor_name, processor_config in yaml.safe_load(processors_raw).items():
            self.config.add_component(
                Component.processor,
                f"{processor_name}/{self._unit_name}/{CUSTOM_COMPONENT_ID}",
                processor_config,
                pipelines=[
                    f"metrics/{self._unit_name}",
                    f"logs/{self._unit_name}",
                    f"traces/{self._unit_name}",
                ],
            )

    def update_jobs_with_cert_paths(
        self, metrics_consumer_jobs: List[Dict], cert_paths: Dict[str, Dict[str, str]]
    ) -> List[Dict]:
        """Update jobs to use certificate file paths instead of certificate content.

        This method updates the TLS configuration of Prometheus scrape jobs to
        reference CA certificates, private keys, and client certificates by file
        path instead of containing the certificate content directly.

        Jobs without certificates written to disk are left untouched: their
        tls_config, including any inline material and fields such as server_name,
        is passed through to the workload config as-is.

        Args:
            metrics_consumer_jobs: List of scrape job dictionaries from MetricsEndpointConsumer
            cert_paths: Dictionary mapping job names to dicts of cert type -> file path

        Returns:
            List of updated scrape job dictionaries with *_file fields pointing to file paths
        """
        for job in metrics_consumer_jobs:
            job_name = job.get("job_name", "default")

            if job_name in cert_paths:
                tls_config = job.get("tls_config", {})
                mapping = {"ca": "ca_file", "key": "key_file", "cert": "cert_file"}
                for key, file_key in mapping.items():
                    if key not in cert_paths[job_name]:
                        continue
                    tls_config.pop(key, None)
                    tls_config[file_key] = cert_paths[job_name][key]
                job["tls_config"] = tls_config
                logger.debug(f"updated job '{job_name}' with certificate paths")

        return metrics_consumer_jobs

    def add_debug_exporters(self, logs: bool = False, metrics: bool = False, traces: bool = False):
        """Add debug exporters for enabled pipelines.

        We set `use_internal_logger` to False to keep the debug output separate from the
        collector's internal logs.
        """
        pipelines = {"logs": logs, "metrics": metrics, "traces": traces}
        if any(pipelines.values()):
            self.config.add_component(
                Component.exporter,
                "debug/juju-config-enabled",
                {"verbosity": "normal", "use_internal_logger": False},
                pipelines=[
                    f"{pipeline}/{self._unit_name}"
                    for pipeline, enabled in pipelines.items()
                    if enabled
                ],
            )

    def add_external_configs(self, external_configs: List[Dict[str, Any]]) -> None:
        """Merge external configuration into the current config.

        This method merges the provided external configuration dictionary
        into the existing OpenTelemetry Collector configuration.

        Args:
            external_configs: Dictionary containing external configuration to merge.
        """
        for configs in external_configs:
            if not isinstance(configs, dict):
                logger.warning("external config entry is not a mapping, skipping")
                continue

            if "config_yaml" not in configs:
                logger.warning("external configs missing 'config_yaml' key, skipping")
                continue

            if "pipelines" not in configs:
                logger.warning("external configs missing 'pipelines' key, skipping")
                continue

            # Parse YAML with error handling
            try:
                config_block = yaml.safe_load(configs["config_yaml"])
            except yaml.YAMLError as e:
                logger.error("failed to parse external config YAML: %s, skipping", e)
                continue

            if not isinstance(config_block, dict):
                logger.warning("external config YAML must be a mapping, skipping")
                continue

            for config_type, config in config_block.items():
                try:
                    component = Component(config_type)
                except ValueError:
                    logger.warning(
                        "wrong component type '%s' in external config, skipping", config_type
                    )
                    continue

                if not isinstance(config, dict):
                    logger.warning(
                        "component type '%s' must map names to configs, skipping", config_type
                    )
                    continue

                for name, cnf in config.items():
                    comp_name = f"{name}/{self._unit_name}"
                    self.config.add_component(
                        component,
                        comp_name,
                        cnf,
                        pipelines=[
                            f"{getattr(p, 'value', p)}/{self._unit_name}"
                            for p in configs["pipelines"]
                        ],
                    )
                    logger.debug(
                        "component type: '%s', name: '%s' added to config", config_type, comp_name
                    )

    def add_memory_limiter_processor(self, limit_percentage_request) -> None:
        """Configure the memory limiter processor.

        https://github.com/open-telemetry/opentelemetry-collector/tree/main/processor/memorylimiterprocessor

        The limit_percentage_request is converted to a limit_mib and
        spike_limit_mib in the processor config. The spike_limit_mib is
        hardcoded to 20% of the calculated limit_mib. The calculated limits are
        clamped as follows:

        | user input (%) | hard limit (% of total) | soft limit (% of hard) |
        | -10            | 0                       | 0                      |
        | 50             | 50                      | 40                     |
        | 110            | 100                     | 80                     |

        The time between measurements of memory usage is hardcoded to 1 second
        as recommended by the processor's documentation.

        Args:
            limit_percentage_request: The requested hard limit as a percentage
            of total memory at which the processor forces GC.
        """
        hard_limit_percentage = max(0, min(limit_percentage_request, 100))
        hard_limit_mib = hard_limit_percentage * total_memory_mib() // 100
        spike_limit_mib = hard_limit_mib * 20 // 100
        self.config.add_component(
            Component.processor,
            "memory_limiter",
            {
                "check_interval": "1s",
                "limit_mib": hard_limit_mib,
                "spike_limit_mib": spike_limit_mib,
            },
            pipelines=[
                f"metrics/{self._unit_name}",
                f"logs/{self._unit_name}",
                f"traces/{self._unit_name}",
            ],
        )
