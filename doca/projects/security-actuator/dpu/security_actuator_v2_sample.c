/*
 * Copyright (c) 2023-2025 NVIDIA CORPORATION AND AFFILIATES.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted
 * provided that the following conditions are met:
 *     * Redistributions of source code must retain the above copyright notice, this list of
 *       conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above copyright notice, this list of
 *       conditions and the following disclaimer in the documentation and/or other materials
 *       provided with the distribution.
 *     * Neither the name of the NVIDIA CORPORATION nor the names of its contributors may be used
 *       to endorse or promote products derived from this software without specific prior written
 *       permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
 * FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL NVIDIA CORPORATION BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TOR (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <doca_flow.h>
#include <doca_log.h>
#ifdef HAVE_DOCA_TELEMETRY_EXPORTER
#include <doca_telemetry_exporter.h>
#endif

#include <flow_common.h>
#include <flow_switch_common.h>

DOCA_LOG_REGISTER(SECURITY_ACTUATOR_V2);

#define DEFAULT_SRC_IP "10.34.20.4"
#define DEFAULT_DST_IP "66.241.125.232"
#define DEFAULT_DST_PORT 443
#define DEFAULT_DURATION_SEC 30
#define MAX_DURATION_SEC 120
#define DEFAULT_REQUIRE_HIT true
#define NB_SWITCH_PORTS 2
#define NB_ENTRIES 1
#define DEFAULT_TELEMETRY_FLUSH_INTERVAL_MS 1000
#define MAX_TELEMETRY_FLUSH_INTERVAL_MS 60000
#define DEFAULT_CURRENT_RUN_RESET_ON_EXIT true
#define DEFAULT_CURRENT_RUN_RESET_DELAY_SEC 30
#define MAX_CURRENT_RUN_RESET_DELAY_SEC 300
#define ACTUATOR_TELEMETRY_LABEL_COUNT 5

static struct doca_flow_pipe_entry *drop_entry;

struct actuator_match {
	doca_be32_t src_ip;
	doca_be32_t dst_ip;
	doca_be16_t dst_port;
	char src_ip_text[INET_ADDRSTRLEN];
	char dst_ip_text[INET_ADDRSTRLEN];
	uint16_t dst_port_host;
	int duration_sec;
	bool require_hit;
};

struct actuator_telemetry {
	bool enabled;
	bool hold_after_run;
	bool current_run_reset_on_exit;
	int current_run_reset_delay_sec;
#ifdef HAVE_DOCA_TELEMETRY_EXPORTER
	bool metrics_context_created;
	struct doca_telemetry_exporter_schema *schema;
	struct doca_telemetry_exporter_source *source;
	doca_telemetry_exporter_label_set_id_t rule_label_set_id;
	char dst_port_text[16];
	const char *rule_label_values[ACTUATOR_TELEMETRY_LABEL_COUNT];
#endif
};

static doca_error_t parse_ipv4_env(const char *env_name, const char *default_value, doca_be32_t *out, char *text, size_t text_size)
{
	const char *value = getenv(env_name);
	struct in_addr addr;

	if (value == NULL || value[0] == '\0')
		value = default_value;

	if (inet_pton(AF_INET, value, &addr) != 1) {
		DOCA_LOG_ERR("Invalid IPv4 value for %s: %s", env_name, value);
		return DOCA_ERROR_INVALID_VALUE;
	}

	*out = (doca_be32_t)addr.s_addr;
	snprintf(text, text_size, "%s", value);
	return DOCA_SUCCESS;
}

static doca_error_t parse_u16_env(const char *env_name, uint16_t default_value, uint16_t *out)
{
	const char *value = getenv(env_name);
	char *end = NULL;
	unsigned long parsed;

	if (value == NULL || value[0] == '\0') {
		*out = default_value;
		return DOCA_SUCCESS;
	}

	errno = 0;
	parsed = strtoul(value, &end, 10);
	if (errno != 0 || end == value || *end != '\0' || parsed == 0 || parsed > UINT16_MAX) {
		DOCA_LOG_ERR("Invalid uint16 value for %s: %s (allowed: 1-65535)", env_name, value);
		return DOCA_ERROR_INVALID_VALUE;
	}

	*out = (uint16_t)parsed;
	return DOCA_SUCCESS;
}

static doca_error_t parse_positive_int_env(const char *env_name, int default_value, int max_value, int *out)
{
	const char *value = getenv(env_name);
	char *end = NULL;
	long parsed;

	if (value == NULL || value[0] == '\0') {
		*out = default_value;
		return DOCA_SUCCESS;
	}

	errno = 0;
	parsed = strtol(value, &end, 10);
	if (errno != 0 || end == value || *end != '\0' || parsed <= 0 || parsed > max_value) {
		DOCA_LOG_ERR("Invalid positive integer value for %s: %s (allowed: 1-%d)", env_name, value, max_value);
		return DOCA_ERROR_INVALID_VALUE;
	}

	*out = (int)parsed;
	return DOCA_SUCCESS;
}

static doca_error_t parse_nonnegative_int_env(const char *env_name, int default_value, int max_value, int *out)
{
	const char *value = getenv(env_name);
	char *end = NULL;
	long parsed;

	if (value == NULL || value[0] == '\0') {
		*out = default_value;
		return DOCA_SUCCESS;
	}

	errno = 0;
	parsed = strtol(value, &end, 10);
	if (errno != 0 || end == value || *end != '\0' || parsed < 0 || parsed > max_value) {
		DOCA_LOG_ERR("Invalid non-negative integer value for %s: %s (allowed: 0-%d)", env_name, value, max_value);
		return DOCA_ERROR_INVALID_VALUE;
	}

	*out = (int)parsed;
	return DOCA_SUCCESS;
}


static doca_error_t parse_bool_env(const char *env_name, bool default_value, bool *out)
{
	const char *value = getenv(env_name);

	if (value == NULL || value[0] == '\0') {
		*out = default_value;
		return DOCA_SUCCESS;
	}

	if (strcmp(value, "1") == 0 || strcmp(value, "true") == 0 || strcmp(value, "TRUE") == 0 || strcmp(value, "yes") == 0) {
		*out = true;
		return DOCA_SUCCESS;
	}
	if (strcmp(value, "0") == 0 || strcmp(value, "false") == 0 || strcmp(value, "FALSE") == 0 || strcmp(value, "no") == 0) {
		*out = false;
		return DOCA_SUCCESS;
	}

	DOCA_LOG_ERR("Invalid boolean value for %s: %s", env_name, value);
	return DOCA_ERROR_INVALID_VALUE;
}

static doca_error_t load_actuator_match(struct actuator_match *match)
{
	doca_error_t result;

	result = parse_ipv4_env("DPU_ACTUATOR_SRC_IP", DEFAULT_SRC_IP, &match->src_ip, match->src_ip_text, sizeof(match->src_ip_text));
	if (result != DOCA_SUCCESS)
		return result;

	result = parse_ipv4_env("DPU_ACTUATOR_DST_IP", DEFAULT_DST_IP, &match->dst_ip, match->dst_ip_text, sizeof(match->dst_ip_text));
	if (result != DOCA_SUCCESS)
		return result;

	result = parse_u16_env("DPU_ACTUATOR_DST_PORT", DEFAULT_DST_PORT, &match->dst_port_host);
	if (result != DOCA_SUCCESS)
		return result;
	match->dst_port = DOCA_HTOBE16(match->dst_port_host);

	result = parse_positive_int_env("DPU_ACTUATOR_DURATION_SEC", DEFAULT_DURATION_SEC, MAX_DURATION_SEC, &match->duration_sec);
	if (result != DOCA_SUCCESS)
		return result;

	return parse_bool_env("DPU_ACTUATOR_REQUIRE_HIT", DEFAULT_REQUIRE_HIT, &match->require_hit);
}


static const char *get_optional_env(const char *env_name)
{
	const char *value = getenv(env_name);

	if (value == NULL || value[0] == '\0')
		return NULL;
	return value;
}

static doca_error_t actuator_telemetry_init(struct actuator_telemetry *telemetry, const struct actuator_match *actuator_match)
{
	doca_error_t result;
	bool file_enabled = false;
	bool ipc_enabled = false;
	int flush_interval_ms = DEFAULT_TELEMETRY_FLUSH_INTERVAL_MS;
	const char *prometheus_endpoint;

	memset(telemetry, 0, sizeof(*telemetry));

	result = parse_bool_env("DPU_ACTUATOR_TELEMETRY_ENABLE", false, &telemetry->enabled);
	if (result != DOCA_SUCCESS)
		return result;
	result = parse_bool_env("DPU_ACTUATOR_TELEMETRY_HOLD_AFTER_RUN", false, &telemetry->hold_after_run);
	if (result != DOCA_SUCCESS)
		return result;
	result = parse_bool_env("DPU_ACTUATOR_CURRENT_RUN_RESET_ON_EXIT",
				DEFAULT_CURRENT_RUN_RESET_ON_EXIT,
				&telemetry->current_run_reset_on_exit);
	if (result != DOCA_SUCCESS)
		return result;
	result = parse_nonnegative_int_env("DPU_ACTUATOR_CURRENT_RUN_RESET_DELAY_SEC",
					   DEFAULT_CURRENT_RUN_RESET_DELAY_SEC,
					   MAX_CURRENT_RUN_RESET_DELAY_SEC,
					   &telemetry->current_run_reset_delay_sec);
	if (result != DOCA_SUCCESS)
		return result;
	if (!telemetry->enabled)
		return DOCA_SUCCESS;

#ifndef HAVE_DOCA_TELEMETRY_EXPORTER
	DOCA_LOG_INFO("DPU actuator telemetry requested but doca-telemetry-exporter was not available at build time");
	telemetry->enabled = false;
	return DOCA_SUCCESS;
#else
	result = parse_bool_env("DPU_ACTUATOR_TELEMETRY_FILE_ENABLE", false, &file_enabled);
	if (result != DOCA_SUCCESS)
		goto disable_telemetry;
	result = parse_bool_env("DPU_ACTUATOR_TELEMETRY_IPC_ENABLE", false, &ipc_enabled);
	if (result != DOCA_SUCCESS)
		goto disable_telemetry;
	result = parse_positive_int_env("DPU_ACTUATOR_TELEMETRY_FLUSH_INTERVAL_MS",
					DEFAULT_TELEMETRY_FLUSH_INTERVAL_MS,
					MAX_TELEMETRY_FLUSH_INTERVAL_MS,
					&flush_interval_ms);
	if (result != DOCA_SUCCESS)
		goto disable_telemetry;

	prometheus_endpoint = get_optional_env("DPU_ACTUATOR_TELEMETRY_PROMETHEUS_ENDPOINT");
	if (prometheus_endpoint == NULL && !file_enabled && !ipc_enabled) {
		DOCA_LOG_INFO("DPU actuator telemetry enabled but no exporter configured; set PROMETHEUS endpoint, IPC, or file exporter");
		telemetry->enabled = false;
		return DOCA_SUCCESS;
	}

	if (prometheus_endpoint != NULL) {
		if (setenv("PROMETHEUS_ENDPOINT", prometheus_endpoint, 1) != 0) {
			DOCA_LOG_INFO("Failed to set PROMETHEUS_ENDPOINT=%s", prometheus_endpoint);
			result = DOCA_ERROR_INITIALIZATION;
			goto disable_telemetry;
		}
		DOCA_LOG_INFO("DPU actuator telemetry Prometheus endpoint: %s", prometheus_endpoint);
	}

	result = doca_telemetry_exporter_schema_init("security_actuator_metrics", &telemetry->schema);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to init actuator telemetry schema: %s", doca_error_get_descr(result));
		goto disable_telemetry;
	}

	if (file_enabled)
		doca_telemetry_exporter_schema_set_file_write_enabled(telemetry->schema);
	if (ipc_enabled)
		doca_telemetry_exporter_schema_set_ipc_enabled(telemetry->schema);

	result = doca_telemetry_exporter_schema_start(telemetry->schema);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to start actuator telemetry schema: %s", doca_error_get_descr(result));
		goto disable_telemetry;
	}

	result = doca_telemetry_exporter_source_create(telemetry->schema, &telemetry->source);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to create actuator telemetry source: %s", doca_error_get_descr(result));
		goto disable_telemetry;
	}

	{
		const char *source_id = get_optional_env("DPU_ACTUATOR_TELEMETRY_SOURCE_ID");
		const char *source_tag = get_optional_env("DPU_ACTUATOR_TELEMETRY_SOURCE_TAG");

		doca_telemetry_exporter_source_set_id(telemetry->source, source_id != NULL ? source_id : "security_actuator");
		doca_telemetry_exporter_source_set_tag(telemetry->source, source_tag != NULL ? source_tag : "dpu_security_actuator");
	}

	result = doca_telemetry_exporter_source_start(telemetry->source);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to start actuator telemetry source: %s", doca_error_get_descr(result));
		goto disable_telemetry;
	}

	result = doca_telemetry_exporter_metrics_create_context(telemetry->source);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to create actuator telemetry metrics context: %s", doca_error_get_descr(result));
		goto disable_telemetry;
	}
	telemetry->metrics_context_created = true;

	result = doca_telemetry_exporter_metrics_set_flush_interval_ms(telemetry->source, flush_interval_ms);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to set actuator telemetry flush interval: %s", doca_error_get_descr(result));
		goto disable_telemetry;
	}

	result = doca_telemetry_exporter_metrics_add_constant_label(telemetry->source, "application", "security_actuator");
	if (result != DOCA_SUCCESS)
		goto disable_telemetry;
	{
		const char *node = get_optional_env("DPU_ACTUATOR_TELEMETRY_NODE");
		const char *cluster = get_optional_env("DPU_ACTUATOR_TELEMETRY_CLUSTER");

		if (node != NULL) {
			result = doca_telemetry_exporter_metrics_add_constant_label(telemetry->source, "node", node);
			if (result != DOCA_SUCCESS)
				goto disable_telemetry;
		}
		if (cluster != NULL) {
			result = doca_telemetry_exporter_metrics_add_constant_label(telemetry->source, "cluster", cluster);
			if (result != DOCA_SUCCESS)
				goto disable_telemetry;
		}
	}

	{
		const char *label_names[ACTUATOR_TELEMETRY_LABEL_COUNT] = {"src_ip", "dst_ip", "dst_port", "proto", "action"};

		result = doca_telemetry_exporter_metrics_add_label_names(telemetry->source,
									 label_names,
									 ACTUATOR_TELEMETRY_LABEL_COUNT,
									 &telemetry->rule_label_set_id);
		if (result != DOCA_SUCCESS)
			goto disable_telemetry;
	}

	snprintf(telemetry->dst_port_text, sizeof(telemetry->dst_port_text), "%u", actuator_match->dst_port_host);
	telemetry->rule_label_values[0] = actuator_match->src_ip_text;
	telemetry->rule_label_values[1] = actuator_match->dst_ip_text;
	telemetry->rule_label_values[2] = telemetry->dst_port_text;
	telemetry->rule_label_values[3] = "tcp";
	telemetry->rule_label_values[4] = "drop";

	DOCA_LOG_INFO("DPU actuator telemetry metrics enabled");
	return DOCA_SUCCESS;

disable_telemetry:
	{
		bool current_run_reset_on_exit = telemetry->current_run_reset_on_exit;
		int current_run_reset_delay_sec = telemetry->current_run_reset_delay_sec;

		DOCA_LOG_INFO("Disabling optional actuator telemetry after init failure");
		if (telemetry->metrics_context_created)
			doca_telemetry_exporter_metrics_destroy_context(telemetry->source);
		if (telemetry->source != NULL)
			doca_telemetry_exporter_source_destroy(telemetry->source);
		if (telemetry->schema != NULL)
			doca_telemetry_exporter_schema_destroy(telemetry->schema);
		memset(telemetry, 0, sizeof(*telemetry));
		telemetry->current_run_reset_on_exit = current_run_reset_on_exit;
		telemetry->current_run_reset_delay_sec = current_run_reset_delay_sec;
		return DOCA_SUCCESS;
	}
#endif
}

static void actuator_telemetry_destroy(struct actuator_telemetry *telemetry)
{
#ifdef HAVE_DOCA_TELEMETRY_EXPORTER
	if (!telemetry->enabled)
		return;
	if (telemetry->metrics_context_created)
		doca_telemetry_exporter_metrics_destroy_context(telemetry->source);
	if (telemetry->source != NULL)
		doca_telemetry_exporter_source_destroy(telemetry->source);
	if (telemetry->schema != NULL)
		doca_telemetry_exporter_schema_destroy(telemetry->schema);
#endif
	telemetry->enabled = false;
}

static void actuator_textfile_emit(const struct doca_flow_resource_query *query_stats,
				   bool rule_enabled,
				   bool current_run_reset)
{
	const char *path = get_optional_env("DPU_ACTUATOR_TEXTFILE_METRICS_PATH");
	const char *src_ip = get_optional_env("DPU_ACTUATOR_SRC_IP");
	const char *dst_ip = get_optional_env("DPU_ACTUATOR_DST_IP");
	const char *dst_port = get_optional_env("DPU_ACTUATOR_DST_PORT");
	uint64_t current_run_pkts;
	uint64_t current_run_bytes;
	char tmp_path[512];
	FILE *fp;

	if (path == NULL)
		return;
	if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path) >= (int)sizeof(tmp_path)) {
		DOCA_LOG_INFO("Textfile metrics path too long: %s", path);
		return;
	}

	fp = fopen(tmp_path, "w");
	if (fp == NULL) {
		DOCA_LOG_INFO("Failed to open textfile metrics path %s: %s", tmp_path, strerror(errno));
		return;
	}

	if (src_ip == NULL)
		src_ip = DEFAULT_SRC_IP;
	if (dst_ip == NULL)
		dst_ip = DEFAULT_DST_IP;
	if (dst_port == NULL)
		dst_port = "443";

	current_run_pkts = current_run_reset ? 0 : (uint64_t)query_stats->counter.total_pkts;
	current_run_bytes = current_run_reset ? 0 : (uint64_t)query_stats->counter.total_bytes;

	fprintf(fp, "# HELP dpu_security_actuator_drop_packets_total Packets dropped by DPU security actuator\n");
	fprintf(fp, "# TYPE dpu_security_actuator_drop_packets_total counter\n");
	fprintf(fp,
		"dpu_security_actuator_drop_packets_total{application=\"security_actuator\",node=\"node4\",cluster=\"sandbox\",src_ip=\"%s\",dst_ip=\"%s\",dst_port=\"%s\",proto=\"tcp\",action=\"drop\"} %" PRIu64 "\n",
		src_ip,
		dst_ip,
		dst_port,
		(uint64_t)query_stats->counter.total_pkts);
	fprintf(fp, "# HELP dpu_security_actuator_drop_bytes_total Bytes dropped by DPU security actuator\n");
	fprintf(fp, "# TYPE dpu_security_actuator_drop_bytes_total counter\n");
	fprintf(fp,
		"dpu_security_actuator_drop_bytes_total{application=\"security_actuator\",node=\"node4\",cluster=\"sandbox\",src_ip=\"%s\",dst_ip=\"%s\",dst_port=\"%s\",proto=\"tcp\",action=\"drop\"} %" PRIu64 "\n",
		src_ip,
		dst_ip,
		dst_port,
		(uint64_t)query_stats->counter.total_bytes);
	fprintf(fp, "# HELP dpu_security_actuator_current_run_drop_packets Packets dropped by the current/last DPU actuator run\n");
	fprintf(fp, "# TYPE dpu_security_actuator_current_run_drop_packets gauge\n");
	fprintf(fp,
		"dpu_security_actuator_current_run_drop_packets{application=\"security_actuator\",node=\"node4\",cluster=\"sandbox\",src_ip=\"%s\",dst_ip=\"%s\",dst_port=\"%s\",proto=\"tcp\",action=\"drop\"} %" PRIu64 "\n",
		src_ip,
		dst_ip,
		dst_port,
		current_run_pkts);
	fprintf(fp, "# HELP dpu_security_actuator_current_run_drop_bytes Bytes dropped by the current/last DPU actuator run\n");
	fprintf(fp, "# TYPE dpu_security_actuator_current_run_drop_bytes gauge\n");
	fprintf(fp,
		"dpu_security_actuator_current_run_drop_bytes{application=\"security_actuator\",node=\"node4\",cluster=\"sandbox\",src_ip=\"%s\",dst_ip=\"%s\",dst_port=\"%s\",proto=\"tcp\",action=\"drop\"} %" PRIu64 "\n",
		src_ip,
		dst_ip,
		dst_port,
		current_run_bytes);
	fprintf(fp, "# HELP dpu_security_actuator_rule_enabled Whether the DPU security actuator rule is currently enabled\n");
	fprintf(fp, "# TYPE dpu_security_actuator_rule_enabled gauge\n");
	fprintf(fp,
		"dpu_security_actuator_rule_enabled{application=\"security_actuator\",node=\"node4\",cluster=\"sandbox\",src_ip=\"%s\",dst_ip=\"%s\",dst_port=\"%s\",proto=\"tcp\",action=\"drop\"} %u\n",
		src_ip,
		dst_ip,
		dst_port,
		rule_enabled ? 1 : 0);

	if (fclose(fp) != 0) {
		DOCA_LOG_INFO("Failed to close textfile metrics path %s: %s", tmp_path, strerror(errno));
		return;
	}
	if (rename(tmp_path, path) != 0)
		DOCA_LOG_INFO("Failed to publish textfile metrics path %s: %s", path, strerror(errno));
}

static void actuator_telemetry_emit(struct actuator_telemetry *telemetry,
					    const struct doca_flow_resource_query *query_stats,
					    bool rule_enabled,
					    bool current_run_reset)
{
	const double current_run_pkts = current_run_reset ? 0.0 : (double)query_stats->counter.total_pkts;
	const double current_run_bytes = current_run_reset ? 0.0 : (double)query_stats->counter.total_bytes;

	actuator_textfile_emit(query_stats, rule_enabled, current_run_reset);
#ifdef HAVE_DOCA_TELEMETRY_EXPORTER
	doca_error_t result;
	uint64_t timestamp;

	if (!telemetry->enabled)
		return;

	result = doca_telemetry_exporter_get_timestamp(&timestamp);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to get actuator telemetry timestamp: %s", doca_error_get_descr(result));
		return;
	}

	result = doca_telemetry_exporter_metrics_add_counter(telemetry->source,
							       timestamp,
							       "dpu_security_actuator_drop_packets_total",
							       query_stats->counter.total_pkts,
							       telemetry->rule_label_set_id,
							       telemetry->rule_label_values);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to emit actuator packet counter: %s", doca_error_get_descr(result));
		return;
	}

	result = doca_telemetry_exporter_metrics_add_counter(telemetry->source,
							       timestamp,
							       "dpu_security_actuator_drop_bytes_total",
							       query_stats->counter.total_bytes,
							       telemetry->rule_label_set_id,
							       telemetry->rule_label_values);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to emit actuator byte counter: %s", doca_error_get_descr(result));
		return;
	}

	result = doca_telemetry_exporter_metrics_add_gauge(telemetry->source,
							     timestamp,
							     "dpu_security_actuator_current_run_drop_packets",
							     current_run_pkts,
							     telemetry->rule_label_set_id,
							     telemetry->rule_label_values);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to emit actuator current-run packet gauge: %s", doca_error_get_descr(result));
		return;
	}

	result = doca_telemetry_exporter_metrics_add_gauge(telemetry->source,
							     timestamp,
							     "dpu_security_actuator_current_run_drop_bytes",
							     current_run_bytes,
							     telemetry->rule_label_set_id,
							     telemetry->rule_label_values);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to emit actuator current-run byte gauge: %s", doca_error_get_descr(result));
		return;
	}

	result = doca_telemetry_exporter_metrics_add_gauge(telemetry->source,
							     timestamp,
							     "dpu_security_actuator_rule_enabled",
							     rule_enabled ? 1.0 : 0.0,
							     telemetry->rule_label_set_id,
							     telemetry->rule_label_values);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_INFO("Failed to emit actuator rule gauge: %s", doca_error_get_descr(result));
		return;
	}

	result = doca_telemetry_exporter_metrics_flush(telemetry->source);
	if (result != DOCA_SUCCESS)
		DOCA_LOG_INFO("Failed to flush actuator telemetry metrics: %s", doca_error_get_descr(result));
#else
	(void)telemetry;
	(void)query_stats;
	(void)rule_enabled;
	(void)current_run_reset;
#endif
}

static void actuator_telemetry_reset_current_run_if_requested(struct actuator_telemetry *telemetry,
							      const struct doca_flow_resource_query *final_stats)
{
	if (!telemetry->current_run_reset_on_exit)
		return;

	if (telemetry->current_run_reset_delay_sec > 0) {
		DOCA_LOG_INFO("Keeping current-run DPU actuator metrics for %ds before reset",
			      telemetry->current_run_reset_delay_sec);
		sleep(telemetry->current_run_reset_delay_sec);
	}

	DOCA_LOG_INFO("Resetting current-run DPU actuator metrics to zero");
	actuator_telemetry_emit(telemetry, final_stats, false, true);
}


static void actuator_telemetry_hold_if_requested(const struct actuator_telemetry *telemetry)
{
	if (!telemetry->enabled || !telemetry->hold_after_run)
		return;

	DOCA_LOG_INFO("DPU actuator telemetry hold enabled; keeping process alive for scrape after rule removal");
	while (true)
		sleep(3600);
}

static doca_error_t create_switch_control_pipe(struct doca_flow_port *switch_port, struct doca_flow_pipe **pipe)
{
	struct doca_flow_pipe_cfg *pipe_cfg;
	doca_error_t result;

	result = doca_flow_pipe_cfg_create(&pipe_cfg, switch_port);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to create control pipe cfg: %s", doca_error_get_descr(result));
		return result;
	}

	result = set_flow_pipe_cfg(pipe_cfg, "SECURITY_ACTUATOR_V2_CONTROL", DOCA_FLOW_PIPE_CONTROL, true);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to set control pipe cfg: %s", doca_error_get_descr(result));
		goto destroy_pipe_cfg;
	}

	result = doca_flow_pipe_create(pipe_cfg, NULL, NULL, pipe);

destroy_pipe_cfg:
	doca_flow_pipe_cfg_destroy(pipe_cfg);
	return result;
}

static doca_error_t add_drop_control_entry(struct doca_flow_pipe *control_pipe,
					   const struct actuator_match *actuator_match,
					   struct entries_status *status)
{
	struct doca_flow_match match;
	struct doca_flow_monitor monitor;
	struct doca_flow_fwd fwd;
	uint8_t priority = 0;
	doca_error_t result;

	memset(&match, 0, sizeof(match));
	memset(&monitor, 0, sizeof(monitor));
	memset(&fwd, 0, sizeof(fwd));

	match.parser_meta.outer_l3_type = DOCA_FLOW_L3_META_IPV4;
	match.parser_meta.outer_l4_type = DOCA_FLOW_L4_META_TCP;
	match.outer.l3_type = DOCA_FLOW_L3_TYPE_IP4;
	match.outer.l4_type_ext = DOCA_FLOW_L4_TYPE_EXT_TCP;
	match.outer.ip4.src_ip = actuator_match->src_ip;
	match.outer.ip4.dst_ip = actuator_match->dst_ip;
	match.outer.tcp.l4_port.dst_port = actuator_match->dst_port;

	monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;
	fwd.type = DOCA_FLOW_FWD_DROP;

	result = doca_flow_pipe_control_add_entry(0,
						  priority,
						  control_pipe,
						  &match,
						  NULL,
						  NULL,
						  NULL,
						  NULL,
						  NULL,
						  &monitor,
						  &fwd,
						  status,
						  &drop_entry);
	if (result != DOCA_SUCCESS)
		DOCA_LOG_ERR("Failed to add switch control drop entry: %s", doca_error_get_descr(result));

	return result;
}

static doca_error_t query_drop_stats(struct doca_flow_resource_query *query_stats)
{
	doca_error_t result;

	result = doca_flow_resource_query_entry(drop_entry, query_stats);
	if (result != DOCA_SUCCESS)
		DOCA_LOG_ERR("Failed to query drop entry: %s", doca_error_get_descr(result));

	return result;
}

static void print_drop_stats(void *user_data)
{
	struct doca_flow_resource_query query_stats;
	struct actuator_telemetry *telemetry = user_data;

	if (query_drop_stats(&query_stats) != DOCA_SUCCESS)
		return;

	DOCA_LOG_INFO("Security actuator V2 drop entry:");
	DOCA_LOG_INFO("\tTotal bytes: %ld", query_stats.counter.total_bytes);
	DOCA_LOG_INFO("\tTotal packets: %ld", query_stats.counter.total_pkts);
	actuator_telemetry_emit(telemetry, &query_stats, true, false);
}

doca_error_t security_actuator_v2_run(int nb_queues, struct flow_switch_ctx *ctx)
{
	struct actuator_match actuator_match;
	struct actuator_telemetry telemetry;
	struct flow_resources resource = {0};
	uint32_t nr_shared_resources[SHARED_RESOURCE_NUM_VALUES] = {0};
	struct doca_flow_port *ports[NB_SWITCH_PORTS];
	uint32_t actions_mem_size[NB_SWITCH_PORTS];
	struct doca_flow_port *switch_port;
	struct doca_flow_pipe *control_pipe;
	struct entries_status status;
	doca_error_t result;

	memset(&status, 0, sizeof(status));
	memset(&telemetry, 0, sizeof(telemetry));
	result = load_actuator_match(&actuator_match);
	if (result != DOCA_SUCCESS)
		return result;

	DOCA_LOG_INFO("Security actuator V2 rule: switch drop tcp src=%s dst=%s dport=%u src_port=* duration=%ds require_hit=%s",
		      actuator_match.src_ip_text,
		      actuator_match.dst_ip_text,
		      actuator_match.dst_port_host,
		      actuator_match.duration_sec,
		      actuator_match.require_hit ? "true" : "false");

	resource.mode = DOCA_FLOW_RESOURCE_MODE_PORT;
	resource.nr_counters = NB_ENTRIES;

	result = init_doca_flow(nb_queues, "switch,hws", &resource, nr_shared_resources);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to init DOCA Flow: %s", doca_error_get_descr(result));
		return result;
	}

	ARRAY_INIT(actions_mem_size, ACTIONS_MEM_SIZE(NB_ENTRIES));
	result = init_doca_flow_switch_ports(ctx->devs_ctx.devs_manager,
					     ctx->devs_ctx.nb_devs,
					     ports,
					     NB_SWITCH_PORTS,
					     actions_mem_size,
					     &resource);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to init switch ports: %s", doca_error_get_descr(result));
		doca_flow_destroy();
		return result;
	}

	switch_port = doca_flow_port_switch_get(NULL);
	if (switch_port == NULL) {
		DOCA_LOG_ERR("Failed to get DOCA Flow switch port");
		stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();
		return DOCA_ERROR_BAD_STATE;
	}

	result = create_switch_control_pipe(switch_port, &control_pipe);
	if (result != DOCA_SUCCESS) {
		stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();
		return result;
	}

	result = add_drop_control_entry(control_pipe, &actuator_match, &status);
	if (result != DOCA_SUCCESS) {
		stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();
		return result;
	}

	result = doca_flow_entries_process(switch_port, 0, DEFAULT_TIMEOUT_US, NB_ENTRIES);
	if (result != DOCA_SUCCESS) {
		DOCA_LOG_ERR("Failed to process switch control entries: %s", doca_error_get_descr(result));
		stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();
		return result;
	}

	if (status.nb_processed != NB_ENTRIES || status.failure) {
		DOCA_LOG_ERR("Failed to process switch control drop entry");
		stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();
		return DOCA_ERROR_BAD_STATE;
	}

	result = actuator_telemetry_init(&telemetry, &actuator_match);
	if (result != DOCA_SUCCESS) {
		stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();
		return result;
	}

	flow_wait_for_packets(actuator_match.duration_sec, print_drop_stats, &telemetry);

	{
		struct doca_flow_resource_query final_stats;
		bool final_stats_valid = false;
		doca_error_t run_result = DOCA_SUCCESS;
		doca_error_t cleanup_result;

		result = query_drop_stats(&final_stats);
		if (result == DOCA_SUCCESS) {
			final_stats_valid = true;
			actuator_telemetry_emit(&telemetry, &final_stats, true, false);
		} else if (actuator_match.require_hit) {
			run_result = result;
		}

		if (actuator_match.require_hit && final_stats_valid && final_stats.counter.total_pkts == 0) {
			DOCA_LOG_ERR("Security actuator V2 proof failed: drop counter stayed zero");
			run_result = DOCA_ERROR_BAD_STATE;
		}

		cleanup_result = stop_doca_flow_ports(NB_SWITCH_PORTS, ports);
		doca_flow_destroy();

		if (cleanup_result == DOCA_SUCCESS && final_stats_valid) {
			actuator_telemetry_emit(&telemetry, &final_stats, false, false);
			actuator_telemetry_reset_current_run_if_requested(&telemetry, &final_stats);
		} else if (cleanup_result != DOCA_SUCCESS) {
			DOCA_LOG_INFO("Skipping rule_enabled=false telemetry because DOCA Flow cleanup failed: %s",
				      doca_error_get_descr(cleanup_result));
		}

		if (run_result == DOCA_SUCCESS && cleanup_result == DOCA_SUCCESS)
			actuator_telemetry_hold_if_requested(&telemetry);

		actuator_telemetry_destroy(&telemetry);

		if (run_result != DOCA_SUCCESS)
			return run_result;
		return cleanup_result;
	}
}
