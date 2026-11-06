/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief Port management service messages (TS 24.539 clause 8) carried in the
 *        Port management information container (TS 24.501 §9.11.4.27)
 */

#include "PortManagementInformationContainer.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "common/utils/LOG/log.h"
#include "common/utils/assertions.h"
#include "common/utils/eq_check.h"

/* 2-octet length field of an LV-E or TLV-E element */
#define PMS_LENGTH_SIZE 2
/* TLV-E header: IEI, then a 2-octet length */
#define PMS_TLV_E_HEADER_LEN 3
/* Largest contents of a MANAGE PORT COMPLETE IE: 65534 octets with its header (TS 24.539 §9.3, §9.4, §9.5) */
#define PMS_IE_MAX_CONTENTS_LEN (65534 - PMS_TLV_E_HEADER_LEN)
/* 1-octet "number of" fields of the port status and port update result IEs */
#define PMS_MAX_COUNT 255
/* Port parameter or PTP instance parameter name (TS 24.539 Figures 9.2.4, 9.15.4) */
#define PMS_NAME_SIZE 2
/* MANAGE PORT COMMAND: message type, then the length of the port management list (TS 24.539 Table 8.1.1.1) */
#define MANAGE_PORT_COMMAND_MIN_LEN 3
/* PTP instance: length, then PTP instance ID (TS 24.539 Figure 9.15.2) */
#define PTP_INSTANCE_HEADER_LEN 4
/* PTP instance parameter: name, then a 1-octet length (TS 24.539 Figure 9.15.4) */
#define PTP_INSTANCE_PARAM_HEADER_LEN 3
/* Port parameter status: name, then a 2-octet length (TS 24.539 Figure 9.4.3) */
#define PORT_PARAM_STATUS_HEADER_LEN 4
/* Port parameter update: name, then a 1-octet length (TS 24.539 Figure 9.5.3) */
#define PORT_PARAM_UPDATE_HEADER_LEN 3
/* Longer values go to the extended port update contents (TS 24.539 Table 9.5.1 NOTE) */
#define PORT_PARAM_UPDATE_MAX_VALUE_LEN 255
/* Extended port parameter update: name, then a 2-octet length (TS 24.539 Figure 9.5.7) */
#define EXT_PORT_PARAM_UPDATE_HEADER_LEN 4
/* Port parameter error: name, then the port management service cause (TS 24.539 Figures 9.4.5, 9.5.5) */
#define PORT_PARAM_ERROR_LEN 3
/* Longest port management capability LV-E of a PORT MANAGEMENT CAPABILITY (TS 24.539 Table 8.6.1.1) */
#define PORT_MANAGEMENT_CAPABILITY_MAX_LV_E_LEN 65533

static uint16_t get_u16(const uint8_t *buf)
{
  return (uint16_t)((buf[0] << 8) | buf[1]);
}

static void put_u16(uint8_t *buf, uint16_t value)
{
  buf[0] = value >> 8;
  buf[1] = value & 0xff;
}

/** @brief Grow a heap array of n elements by one zeroed element at its end */
static void *append_element(void *array, int n, size_t size)
{
  uint8_t *grown = realloc(array, (n + 1) * size);
  AssertFatal(grown != NULL, "out of memory for %d elements of %zu octets\n", n + 1, size);
  memset(grown + n * size, 0, size);
  return grown;
}

/** @brief Value length of the PTP instance parameters the UE interprets (TS 24.539 Table 9.15.1), -1 for the others */
static int get_ptp_param_len(uint16_t name)
{
  switch (name) {
    case PTP_PARAM_PTP_PROFILE:
      return PTP_PROFILE_LEN;
    case PTP_PARAM_CLOCK_IDENTITY:
      return PTP_CLOCK_IDENTITY_LEN;
    case PTP_PARAM_DOMAIN_NUMBER:
      return PTP_DOMAIN_NUMBER_LEN;
    case PTP_PARAM_SDO_ID:
      return PTP_SDO_ID_LEN;
    case PTP_PARAM_INSTANCE_ENABLE:
    case PTP_PARAM_PTP_PORT_ENABLED:
      return PTP_BOOLEAN_LEN;
    default:
      return -1;
  }
}

/** @brief Log why a MANAGE PORT COMMAND is ignored, drop what was decoded so nothing is applied, and return -1 */
__attribute__((format(printf, 3, 4))) static int ignore_manage_port_command(manage_port_command_msg_t *msg,
                                                                            const char *rule,
                                                                            const char *fmt,
                                                                            ...)
{
  char reason[160];
  va_list args;
  va_start(args, fmt);
  vsnprintf(reason, sizeof(reason), fmt, args);
  va_end(args);
  LOG_W(NAS, "MANAGE PORT COMMAND - %s, message ignored (%s)\n", reason, rule);
  free_manage_port_command(msg);
  return -1;
}

/** @brief Decode the value part of a PTP instance list (TS 24.539 §9.15) into op->instances */
static int decode_ptp_instance_list(manage_port_command_msg_t *msg, pms_operation_t *op)
{
  if (op->value.len == 0)
    return 0; // a PTP instance list without instances (§9.15: minimum length 3 octets)
  const uint8_t *cur = op->value.buf;
  const uint8_t *end = cur + op->value.len;
  while (cur < end) {
    if (end - cur < PTP_INSTANCE_HEADER_LEN)
      return ignore_manage_port_command(msg, "TS 24.539 7.4", "PTP instance of %td octets", end - cur);
    const uint16_t instance_len = get_u16(cur);
    if (instance_len < PTP_INSTANCE_HEADER_LEN - PMS_LENGTH_SIZE || instance_len > end - cur - PMS_LENGTH_SIZE)
      return ignore_manage_port_command(msg,
                                        "TS 24.539 7.4",
                                        "PTP instance length %u, %td octets left in the port parameter value",
                                        instance_len,
                                        end - cur - PMS_LENGTH_SIZE);
    op->instances = append_element(op->instances, op->num_instances, sizeof(*op->instances));
    ptp_instance_t *instance = &op->instances[op->num_instances++];
    instance->id = get_u16(cur + PMS_LENGTH_SIZE);
    const uint8_t *instance_end = cur + PMS_LENGTH_SIZE + instance_len;
    cur += PTP_INSTANCE_HEADER_LEN;
    while (cur < instance_end) {
      if (instance_end - cur < PTP_INSTANCE_PARAM_HEADER_LEN)
        return ignore_manage_port_command(msg,
                                          "TS 24.539 7.4",
                                          "PTP instance %u: parameter of %td octets",
                                          instance->id,
                                          instance_end - cur);
      const uint16_t name = get_u16(cur);
      const uint8_t param_len = cur[PMS_NAME_SIZE];
      if (param_len > instance_end - cur - PTP_INSTANCE_PARAM_HEADER_LEN)
        return ignore_manage_port_command(msg,
                                          "TS 24.539 7.4",
                                          "PTP instance %u: parameter %04XH length %u overruns the PTP instance",
                                          instance->id,
                                          name,
                                          param_len);
      const int expected_len = get_ptp_param_len(name);
      if (expected_len >= 0 && param_len != expected_len)
        return ignore_manage_port_command(msg,
                                          "TS 24.539 7.4",
                                          "PTP instance %u: parameter %04XH length %u instead of %d (TS 24.539 9.15)",
                                          instance->id,
                                          name,
                                          param_len,
                                          expected_len);
      instance->params = append_element(instance->params, instance->num_params, sizeof(*instance->params));
      ptp_instance_param_t *param = &instance->params[instance->num_params++];
      param->name = name;
      param->value = create_byte_array(param_len, cur + PTP_INSTANCE_PARAM_HEADER_LEN);
      cur += PTP_INSTANCE_PARAM_HEADER_LEN + param_len;
    }
  }
  return 0;
}

/**
 * @brief MANAGE PORT COMMAND (8.1.1 of 3GPP TS 24.539): message type, then the port management list as LV-E (9.2).
 *        Every length is checked against the length that encloses it; the arrays are sized from the message.
 */
int decode_manage_port_command(manage_port_command_msg_t *msg, const uint8_t *buf, uint32_t len)
{
  memset(msg, 0, sizeof(*msg));
  if (len < 1)
    return ignore_manage_port_command(msg, "TS 24.539 7.2.1", "message too short");
  if (buf[0] != PMS_MANAGE_PORT_COMMAND)
    return ignore_manage_port_command(msg, "TS 24.539 7.3", "message type 0x%02x is not MANAGE PORT COMMAND", buf[0]);
  if (len < MANAGE_PORT_COMMAND_MIN_LEN)
    return ignore_manage_port_command(msg, "TS 24.539 7.4", "port management list missing");
  const uint16_t list_len = get_u16(buf + 1);
  if (list_len == 0 || list_len > len - MANAGE_PORT_COMMAND_MIN_LEN)
    return ignore_manage_port_command(msg,
                                      "TS 24.539 7.4",
                                      "port management list length %u, %u octets present",
                                      list_len,
                                      len - MANAGE_PORT_COMMAND_MIN_LEN);

  const uint8_t *cur = buf + MANAGE_PORT_COMMAND_MIN_LEN;
  const uint8_t *end = cur + list_len;
  while (cur < end) {
    msg->ops = append_element(msg->ops, msg->num_ops, sizeof(*msg->ops));
    pms_operation_t *op = &msg->ops[msg->num_ops++];
    op->code = *cur++;
    bool has_name = true;
    bool has_value = false;
    switch (op->code) {
      case PMS_OP_GET_CAPABILITIES:
        has_name = false;
        break;
      case PMS_OP_READ_PARAMETER:
      case PMS_OP_SUBSCRIBE_NOTIFY:
      case PMS_OP_UNSUBSCRIBE:
        break;
      case PMS_OP_SET_PARAMETER:
      case PMS_OP_SELECTIVE_READ:
      case PMS_OP_SELECTIVE_SUBSCRIBE_NOTIFY:
      case PMS_OP_SELECTIVE_UNSUBSCRIBE:
      case PMS_OP_DELETE_PARAMETER_ENTRY:
        has_value = true;
        break;
      default:
        return ignore_manage_port_command(msg, "TS 24.539 7.4", "spare operation code 0x%02x", op->code);
    }
    if (has_name) {
      if (end - cur < PMS_NAME_SIZE)
        return ignore_manage_port_command(msg, "TS 24.539 7.4", "operation 0x%02x without port parameter name", op->code);
      op->name = get_u16(cur);
      cur += PMS_NAME_SIZE;
    }
    if (has_value) {
      if (end - cur < PMS_LENGTH_SIZE)
        return ignore_manage_port_command(msg, "TS 24.539 7.4", "port parameter %04XH without value length", op->name);
      const uint16_t value_len = get_u16(cur);
      cur += PMS_LENGTH_SIZE;
      if (value_len > end - cur)
        return ignore_manage_port_command(msg,
                                          "TS 24.539 7.4",
                                          "port parameter %04XH value length %u, %td octets left in the port management list",
                                          op->name,
                                          value_len,
                                          end - cur);
      op->value = create_byte_array(value_len, cur);
      cur += value_len;
      if (op->code == PMS_OP_SET_PARAMETER && op->name == PMS_PARAM_PTP_INSTANCE_LIST && decode_ptp_instance_list(msg, op) < 0)
        return -1;
    }
  }
  return MANAGE_PORT_COMMAND_MIN_LEN + list_len;
}

void free_manage_port_command(manage_port_command_msg_t *msg)
{
  for (int i = 0; i < msg->num_ops; i++) {
    pms_operation_t *op = &msg->ops[i];
    free_byte_array(op->value);
    for (int j = 0; j < op->num_instances; j++) {
      for (int k = 0; k < op->instances[j].num_params; k++)
        free_byte_array(op->instances[j].params[k].value);
      free(op->instances[j].params);
    }
    free(op->instances);
  }
  free(msg->ops);
  memset(msg, 0, sizeof(*msg));
}

bool eq_manage_port_command(const manage_port_command_msg_t *a, const manage_port_command_msg_t *b)
{
  _EQ_CHECK_INT(a->num_ops, b->num_ops);
  for (int i = 0; i < a->num_ops; i++) {
    const pms_operation_t *op_a = &a->ops[i];
    const pms_operation_t *op_b = &b->ops[i];
    _EQ_CHECK_INT(op_a->code, op_b->code);
    _EQ_CHECK_INT(op_a->name, op_b->name);
    EQ_CHECK_GENERIC(eq_byte_array(&op_a->value, &op_b->value), "%zu", op_a->value.len, op_b->value.len);
    _EQ_CHECK_INT(op_a->num_instances, op_b->num_instances);
    for (int j = 0; j < op_a->num_instances; j++) {
      const ptp_instance_t *inst_a = &op_a->instances[j];
      const ptp_instance_t *inst_b = &op_b->instances[j];
      _EQ_CHECK_INT(inst_a->id, inst_b->id);
      _EQ_CHECK_INT(inst_a->num_params, inst_b->num_params);
      for (int k = 0; k < inst_a->num_params; k++) {
        _EQ_CHECK_INT(inst_a->params[k].name, inst_b->params[k].name);
        EQ_CHECK_GENERIC(eq_byte_array(&inst_a->params[k].value, &inst_b->params[k].value),
                         "%zu",
                         inst_a->params[k].value.len,
                         inst_b->params[k].value.len);
      }
    }
  }
  return true;
}

/** @brief Contents of the port status IE (octets 4 to z of TS 24.539 Figure 9.4.1) */
static uint32_t get_len_port_status_contents(const manage_port_complete_msg_t *msg)
{
  uint32_t len = 1 + 1 + PORT_PARAM_ERROR_LEN * msg->num_status_errors; // both counters and the errors
  for (int i = 0; i < msg->num_statuses; i++)
    len += PORT_PARAM_STATUS_HEADER_LEN + msg->statuses[i].value.len;
  return len;
}

/** @brief Extended port parameter updates, without their 2-octet length (TS 24.539 Figure 9.5.6) */
static uint32_t get_len_ext_port_updates(const manage_port_complete_msg_t *msg)
{
  uint32_t len = 0;
  for (int i = 0; i < msg->num_updates; i++) {
    if (msg->updates[i].value.len > PORT_PARAM_UPDATE_MAX_VALUE_LEN)
      len += EXT_PORT_PARAM_UPDATE_HEADER_LEN + msg->updates[i].value.len;
  }
  return len;
}

/**
 * @brief Contents of the port update result IE, octets 4 to n of TS 24.539 Figure 9.5.1: the IE length covers the
 *        extended port update contents too (TS 24.539 §9.5)
 */
static uint32_t get_len_port_update_result_contents(const manage_port_complete_msg_t *msg)
{
  uint32_t len = 1 + 1 + PORT_PARAM_ERROR_LEN * msg->num_update_errors; // both counters and the errors
  for (int i = 0; i < msg->num_updates; i++) {
    if (msg->updates[i].value.len <= PORT_PARAM_UPDATE_MAX_VALUE_LEN)
      len += PORT_PARAM_UPDATE_HEADER_LEN + msg->updates[i].value.len;
  }
  const uint32_t ext_len = get_len_ext_port_updates(msg);
  return len + (ext_len ? PMS_LENGTH_SIZE + ext_len : 0);
}

static bool has_port_status(const manage_port_complete_msg_t *msg)
{
  return msg->num_statuses > 0 || msg->num_status_errors > 0;
}

static bool has_port_update_result(const manage_port_complete_msg_t *msg)
{
  return msg->num_updates > 0 || msg->num_update_errors > 0;
}

uint32_t get_len_manage_port_complete(const manage_port_complete_msg_t *msg)
{
  uint32_t len = 1; // message type
  if (msg->num_capabilities > 0)
    len += PMS_TLV_E_HEADER_LEN + PMS_NAME_SIZE * msg->num_capabilities;
  if (has_port_status(msg))
    len += PMS_TLV_E_HEADER_LEN + get_len_port_status_contents(msg);
  if (has_port_update_result(msg))
    len += PMS_TLV_E_HEADER_LEN + get_len_port_update_result_contents(msg);
  return len;
}

static uint8_t *put_tlv_e_header(uint8_t *cur, uint8_t iei, uint32_t contents_len)
{
  *cur++ = iei;
  put_u16(cur, contents_len);
  return cur + PMS_LENGTH_SIZE;
}

static uint8_t *put_port_param_errors(uint8_t *cur, const port_param_error_t *errors, int num_errors)
{
  *cur++ = num_errors;
  for (int i = 0; i < num_errors; i++) {
    put_u16(cur, errors[i].name);
    cur[PMS_NAME_SIZE] = errors[i].cause;
    cur += PORT_PARAM_ERROR_LEN;
  }
  return cur;
}

/**
 * @brief MANAGE PORT COMPLETE (8.2.1 of 3GPP TS 24.539) with the port management capability (9.3), port status (9.4)
 *        and port update result (9.5) IEs, each when it has an entry
 */
int encode_manage_port_complete(const manage_port_complete_msg_t *msg, uint8_t *buf, uint32_t len)
{
  int num_short_updates = 0;
  for (int i = 0; i < msg->num_updates; i++)
    num_short_updates += msg->updates[i].value.len <= PORT_PARAM_UPDATE_MAX_VALUE_LEN;
  if (msg->num_capabilities < 0 || msg->num_statuses < 0 || msg->num_status_errors < 0 || msg->num_updates < 0
      || msg->num_update_errors < 0 || msg->num_statuses > PMS_MAX_COUNT || msg->num_status_errors > PMS_MAX_COUNT
      || num_short_updates > PMS_MAX_COUNT || msg->num_update_errors > PMS_MAX_COUNT)
    return -1;
  if (PMS_NAME_SIZE * msg->num_capabilities > PMS_IE_MAX_CONTENTS_LEN || get_len_port_status_contents(msg) > PMS_IE_MAX_CONTENTS_LEN
      || get_len_port_update_result_contents(msg) > PMS_IE_MAX_CONTENTS_LEN)
    return -1;
  if (len < get_len_manage_port_complete(msg))
    return -1;

  uint8_t *cur = buf;
  *cur++ = PMS_MANAGE_PORT_COMPLETE;
  if (msg->num_capabilities > 0) {
    cur = put_tlv_e_header(cur, IEI_PMS_PORT_MGMT_CAPABILITY, PMS_NAME_SIZE * msg->num_capabilities);
    for (int i = 0; i < msg->num_capabilities; i++, cur += PMS_NAME_SIZE)
      put_u16(cur, msg->capabilities[i]);
  }
  if (has_port_status(msg)) {
    cur = put_tlv_e_header(cur, IEI_PMS_PORT_STATUS, get_len_port_status_contents(msg));
    *cur++ = msg->num_statuses;
    for (int i = 0; i < msg->num_statuses; i++) {
      const port_param_status_t *status = &msg->statuses[i];
      put_u16(cur, status->name);
      put_u16(cur + PMS_NAME_SIZE, status->value.len);
      cur += PORT_PARAM_STATUS_HEADER_LEN;
      if (status->value.len)
        memcpy(cur, status->value.buf, status->value.len);
      cur += status->value.len;
    }
    cur = put_port_param_errors(cur, msg->status_errors, msg->num_status_errors);
  }
  if (has_port_update_result(msg)) {
    cur = put_tlv_e_header(cur, IEI_PMS_PORT_UPDATE_RESULT, get_len_port_update_result_contents(msg));
    *cur++ = num_short_updates;
    for (int i = 0; i < msg->num_updates; i++) {
      const port_param_update_t *update = &msg->updates[i];
      if (update->value.len > PORT_PARAM_UPDATE_MAX_VALUE_LEN)
        continue;
      put_u16(cur, update->name);
      cur[PMS_NAME_SIZE] = update->value.len;
      cur += PORT_PARAM_UPDATE_HEADER_LEN;
      if (update->value.len)
        memcpy(cur, update->value.buf, update->value.len);
      cur += update->value.len;
    }
    cur = put_port_param_errors(cur, msg->update_errors, msg->num_update_errors);
    const uint32_t ext_len = get_len_ext_port_updates(msg);
    if (ext_len) {
      put_u16(cur, ext_len);
      cur += PMS_LENGTH_SIZE;
      for (int i = 0; i < msg->num_updates; i++) {
        const port_param_update_t *update = &msg->updates[i];
        if (update->value.len <= PORT_PARAM_UPDATE_MAX_VALUE_LEN)
          continue;
        put_u16(cur, update->name);
        put_u16(cur + PMS_NAME_SIZE, update->value.len);
        cur += EXT_PORT_PARAM_UPDATE_HEADER_LEN;
        memcpy(cur, update->value.buf, update->value.len);
        cur += update->value.len;
      }
    }
  }
  return cur - buf;
}

uint32_t get_len_port_management_capability(const port_management_capability_msg_t *msg)
{
  return 1 + PMS_LENGTH_SIZE + PMS_NAME_SIZE * (msg->num_names > 0 ? msg->num_names : 0);
}

/** @brief PORT MANAGEMENT CAPABILITY (8.6.1 of 3GPP TS 24.539): message type, then the supported port parameter names as LV-E (9.3)
 */
int encode_port_management_capability(const port_management_capability_msg_t *msg, uint8_t *buf, uint32_t len)
{
  /* LV-E of 4 octets or more (TS 24.539 Table 8.6.1.1): at least one name */
  const uint32_t contents_len = PMS_NAME_SIZE * (msg->num_names > 0 ? msg->num_names : 0);
  if (msg->num_names < 1 || PMS_LENGTH_SIZE + contents_len > PORT_MANAGEMENT_CAPABILITY_MAX_LV_E_LEN
      || len < get_len_port_management_capability(msg))
    return -1;
  int encoded = 0;
  buf[encoded++] = PMS_PORT_MANAGEMENT_CAPABILITY;
  put_u16(buf + encoded, contents_len);
  encoded += PMS_LENGTH_SIZE;
  for (int i = 0; i < msg->num_names; i++) {
    put_u16(buf + encoded, msg->names[i]);
    encoded += PMS_NAME_SIZE;
  }
  return encoded;
}

const ptp_instance_param_t *get_ptp_instance_param(const ptp_instance_t *instance, uint16_t name)
{
  for (int i = 0; i < instance->num_params; i++) {
    if (instance->params[i].name == name)
      return &instance->params[i];
  }
  return NULL;
}
