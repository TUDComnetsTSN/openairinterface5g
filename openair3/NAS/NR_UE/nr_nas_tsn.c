/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief UE side of the DS-TT of a PDU session: the port management information containers it sends and receives
 *        (TS 24.501 §6.3.2.3, §6.4.1.2; TS 24.539 §5.2)
 */

#include "nr_nas_tsn.h"
#include <stdio.h>
#include <string.h>
#include "common/platform_types.h"
#include "common/utils/LOG/log.h"
#include "common/utils/utils.h"
#include "PduSessionEstablishmentAccept.h"

/* Deployment-specific port parameter (TS 24.539 Table 9.2.1) the DS-TT supports, set and read like the others */
#define TSN_DEPLOYMENT_SPECIFIC_PARAM 0x8000

/* DS-TT values of the placeholder helpers below. The UE's PDU-session configuration has no DS-TT section, so they are
 * compiled in: the port MAC address the TSN AF sends as ueMac, and the port parameters the DS-TT supports. */
static const uint8_t dstt_fixed_mac[ETH_ALEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x38};
static const uint16_t dstt_supported_port_params[] = {PMS_PARAM_PTP_INSTANCE_LIST, TSN_DEPLOYMENT_SPECIFIC_PARAM};

/* defaultDS values of a PTP instance as text (TS 24.539 Table 9.15.1), "-" when absent */
typedef struct {
  char domain[12];
  char sdo_id[12];
  char clock_identity[3 * PTP_CLOCK_IDENTITY_LEN];
  char enable[4];
} ptp_instance_text_t;

static uint32_t get_u32(const uint8_t *buf)
{
  return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) | ((uint32_t)buf[2] << 8) | buf[3];
}

/** @brief The parameter of a PTP instance with this name and value length, or NULL */
static const ptp_instance_param_t *get_ptp_param_of_len(const ptp_instance_t *instance, uint16_t name, size_t len)
{
  const ptp_instance_param_t *param = get_ptp_instance_param(instance, name);
  return param && param->value.len == len ? param : NULL;
}

/** @brief Text of the defaultDS values of a PTP instance */
static void get_ptp_instance_text(const ptp_instance_t *instance, ptp_instance_text_t *text)
{
  snprintf(text->domain, sizeof(text->domain), "-");
  snprintf(text->sdo_id, sizeof(text->sdo_id), "-");
  snprintf(text->clock_identity, sizeof(text->clock_identity), "-");
  snprintf(text->enable, sizeof(text->enable), "-");
  const ptp_instance_param_t *param = get_ptp_param_of_len(instance, PTP_PARAM_DOMAIN_NUMBER, PTP_DOMAIN_NUMBER_LEN);
  if (param)
    snprintf(text->domain, sizeof(text->domain), "%u", get_u32(param->value.buf));
  param = get_ptp_param_of_len(instance, PTP_PARAM_SDO_ID, PTP_SDO_ID_LEN);
  if (param)
    snprintf(text->sdo_id, sizeof(text->sdo_id), "0x%x", get_u32(param->value.buf));
  param = get_ptp_param_of_len(instance, PTP_PARAM_CLOCK_IDENTITY, PTP_CLOCK_IDENTITY_LEN);
  if (param) {
    const uint8_t *id = param->value.buf;
    snprintf(text->clock_identity,
             sizeof(text->clock_identity),
             "%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x",
             id[0],
             id[1],
             id[2],
             id[3],
             id[4],
             id[5],
             id[6],
             id[7]);
  }
  param = get_ptp_param_of_len(instance, PTP_PARAM_INSTANCE_ENABLE, PTP_BOOLEAN_LEN);
  if (param)
    snprintf(text->enable, sizeof(text->enable), "%u", param->value.buf[0]);
}

/** @brief The first Set operation on a port parameter, NULL if the command has none */
static const pms_operation_t *get_set_op(const manage_port_command_msg_t *msg, uint16_t name)
{
  for (int i = 0; i < msg->num_ops; i++) {
    if (msg->ops[i].code == PMS_OP_SET_PARAMETER && msg->ops[i].name == name)
      return &msg->ops[i];
  }
  return NULL;
}

static bool is_dstt_supported_port_param(uint16_t name)
{
  for (size_t i = 0; i < sizeofArray(dstt_supported_port_params); i++) {
    if (dstt_supported_port_params[i] == name)
      return true;
  }
  return false;
}

/** @brief Placeholder DS-TT: compiled-in port MAC address and PORT MANAGEMENT CAPABILITY (out->pmic, freed by the caller) */
// TODO: ask the DS-TT on the Ethernet port of the PDU session (pdu_session_config_t::ifname) for the MAC address
// of that port and for a PORT MANAGEMENT CAPABILITY listing the port parameters it supports, which the UE includes
// in the PDU SESSION ESTABLISHMENT REQUEST (TS 24.501 §6.4.1.2 b) d), TS 24.539 §5.2.3.2).
static bool dstt_info_from_fixed_values(dstt_establishment_info_t *out)
{
  const port_management_capability_msg_t capability = {.num_names = sizeofArray(dstt_supported_port_params),
                                                       .names = dstt_supported_port_params};
  const uint32_t len = get_len_port_management_capability(&capability);
  uint8_t *buf = malloc_or_fail(len);
  const int encoded = encode_port_management_capability(&capability, buf, len);
  if (encoded < 0) {
    LOG_E(NAS, "encode_port_management_capability failure\n");
    free(buf);
    return false;
  }
  memcpy(out->mac, dstt_fixed_mac, ETH_ALEN);
  out->pmic = (byte_array_t){.len = encoded, .buf = buf}; // handed over to the caller

  char names[6 * sizeofArray(dstt_supported_port_params)] = {0}; // "XXXXH," per name
  for (int i = 0, n = 0; i < capability.num_names; i++)
    n += snprintf(names + n, sizeof(names) - n, "%s%04XH", i ? "," : "", capability.names[i]);
  const uint8_t *mac = out->mac;
  LOG_A(NAS,
        "[TSN]: DS-TT MAC + PMIC from dstt_info_from_fixed_values() -> PDU SESSION ESTABLISHMENT REQUEST "
        "(mac=%02x:%02x:%02x:%02x:%02x:%02x, capabilities=%s)\n",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        names);
  return true;
}

bool dstt_get_establishment_info(const nr_ue_nas_t *nas, const pdu_session_config_t *pdu, dstt_establishment_info_t *out)
{
  UNUSED(nas);
  if (!pdu->tpmic)
    return false;
  if (pdu->type != PDU_SESSION_TYPE_ETHER) {
    LOG_W(NAS, "[TSN]: PDU session %d: tpmic needs an Ethernet PDU session, no DS-TT\n", pdu->id);
    return false;
  }
  return dstt_info_from_fixed_values(out);
}

void nr_nas_tsn_reset_session(nr_ue_nas_t *nas, int pdu_session_id)
{
  if (pdu_session_id <= 0 || pdu_session_id >= MAX_NUM_PSI)
    return;
  nas_ue_pdu_tsn_t *tsn = &nas->pdu_tsn[pdu_session_id];
  if (tsn->port_command) {
    free_manage_port_command(tsn->port_command);
    free(tsn->port_command);
  }
  *tsn = (nas_ue_pdu_tsn_t){0};
}

const manage_port_command_msg_t *nr_nas_tsn_hold_port_command(nr_ue_nas_t *nas, int pdu_session_id, const byte_array_t *pmic)
{
  if (pdu_session_id <= 0 || pdu_session_id >= MAX_NUM_PSI) {
    LOG_E(NAS, "invalid PDU session ID %d for a port management information container\n", pdu_session_id);
    return NULL;
  }
  nas_ue_pdu_tsn_t *tsn = &nas->pdu_tsn[pdu_session_id];
  if (!tsn->tpmic) {
    LOG_W(NAS,
          "[TSN]: PDU session %d: port management information container ignored: no DS-TT, TPMIC not set (TS 24.501 6.3.2.2)\n",
          pdu_session_id);
    return NULL;
  }

  /* A malformed message is ignored as a whole and changes nothing (TS 24.539 §7.2.1, §7.3, §7.4) */
  manage_port_command_msg_t command;
  if (decode_manage_port_command(&command, pmic->buf, pmic->len) < 0) {
    LOG_W(NAS,
          "[TSN]: PDU session %d: MANAGE PORT COMMAND message ignored: %zu octets not decodable, nothing applied\n",
          pdu_session_id,
          pmic->len);
    return NULL;
  }
  if (tsn->port_command)
    free_manage_port_command(tsn->port_command);
  else
    tsn->port_command = calloc_or_fail(1, sizeof(*tsn->port_command));
  *tsn->port_command = command;

  const manage_port_command_msg_t *held = tsn->port_command;
  const pms_operation_t *op = get_set_op(held, PMS_PARAM_PTP_INSTANCE_LIST);
  if (!op || op->num_instances == 0)
    LOG_I(NAS, "[TSN]: PDU session %d: MANAGE PORT COMMAND with %d operations, no PTP instance\n", pdu_session_id, held->num_ops);
  for (int i = 0; op && i < op->num_instances; i++) {
    ptp_instance_text_t text;
    get_ptp_instance_text(&op->instances[i], &text);
    LOG_I(NAS,
          "[TSN]: PDU session %d: MANAGE PORT COMMAND ptp_instance=%u domain=%s sdoId=%s clockIdentity=%s enable=%s\n",
          pdu_session_id,
          op->instances[i].id,
          text.domain,
          text.sdo_id,
          text.clock_identity,
          text.enable);
  }
  return held;
}

/**
 * @brief Placeholder DS-TT: MANAGE PORT COMPLETE built from the held command msg, with the compiled-in port parameters
 *        as capabilities, each Read answered by the value msg sets and each Set of a supported parameter accepted;
 *        *complete is allocated here and handed over to the caller
 */
// TODO: hand the MANAGE PORT COMMAND to the DS-TT of this PDU session, which runs each operation
// on its port and answers MANAGE PORT COMPLETE from its real state: its capabilities, the current values it reads, the
// values it sets or a cause for each it could not, and the subscriptions, selective operations and deletions
// (TS 24.539 §5.2.1.3). The UE returns that answer in the PDU SESSION MODIFICATION COMPLETE (TS 24.501 §6.3.2.3).
static bool answer_from_held_command(uint8_t pdu_session_id, const manage_port_command_msg_t *msg, byte_array_t *complete)
{
  /* Each operation gives at most one entry; the values are borrowed from msg, which outlives the encoding */
  port_param_status_t *statuses = calloc_or_fail(msg->num_ops, sizeof(*statuses));
  port_param_error_t *status_errors = calloc_or_fail(msg->num_ops, sizeof(*status_errors));
  port_param_update_t *updates = calloc_or_fail(msg->num_ops, sizeof(*updates));
  port_param_error_t *update_errors = calloc_or_fail(msg->num_ops, sizeof(*update_errors));
  manage_port_complete_msg_t answer = {.statuses = statuses,
                                       .status_errors = status_errors,
                                       .updates = updates,
                                       .update_errors = update_errors};
  for (int i = 0; i < msg->num_ops; i++) {
    const pms_operation_t *op = &msg->ops[i];
    const bool supported = is_dstt_supported_port_param(op->name);
    switch (op->code) {
      case PMS_OP_GET_CAPABILITIES:
        answer.num_capabilities = sizeofArray(dstt_supported_port_params);
        answer.capabilities = dstt_supported_port_params;
        break;
      case PMS_OP_READ_PARAMETER: {
        /* No port state to read: the value the held command sets is the current value */
        const pms_operation_t *set = supported ? get_set_op(msg, op->name) : NULL;
        if (set)
          statuses[answer.num_statuses++] = (port_param_status_t){.name = op->name, .value = set->value};
        else
          status_errors[answer.num_status_errors++] =
              (port_param_error_t){.name = op->name,
                                   .cause = supported ? PMS_CAUSE_PARAMETER_VALUE_UNAVAILABLE : PMS_CAUSE_PARAMETER_NOT_SUPPORTED};
        break;
      }
      case PMS_OP_SET_PARAMETER:
        if (supported)
          updates[answer.num_updates++] = (port_param_update_t){.name = op->name, .value = op->value};
        else
          update_errors[answer.num_update_errors++] =
              (port_param_error_t){.name = op->name, .cause = PMS_CAUSE_PARAMETER_NOT_SUPPORTED};
        break;
      default:
        break; // subscriptions, selective operations and deletions stay unanswered (see the TODO above)
    }
  }

  const uint32_t len = get_len_manage_port_complete(&answer);
  uint8_t *buf = malloc_or_fail(len);
  const int encoded = encode_manage_port_complete(&answer, buf, len);
  free(statuses);
  free(status_errors);
  free(updates);
  free(update_errors);
  if (encoded < 0) {
    LOG_E(NAS, "encode_manage_port_complete failure\n");
    free(buf);
    return false;
  }
  *complete = (byte_array_t){.len = encoded, .buf = buf}; // handed over to the caller

  const pms_operation_t *op = get_set_op(msg, PMS_PARAM_PTP_INSTANCE_LIST);
  if (op && op->num_instances > 0) {
    ptp_instance_text_t text;
    get_ptp_instance_text(&op->instances[0], &text);
    LOG_A(NAS,
          "[TSN]: PMIC from answer_from_held_command() -> PDU SESSION MODIFICATION COMPLETE "
          "(pdu_session=%d, ptp_instance=%u, domain=%s, sdoId=%s, clockIdentity=%s)\n",
          pdu_session_id,
          op->instances[0].id,
          text.domain,
          text.sdo_id,
          text.clock_identity);
  } else {
    LOG_A(NAS,
          "[TSN]: PMIC from answer_from_held_command() -> PDU SESSION MODIFICATION COMPLETE "
          "(pdu_session=%d, ptp_instance=none, capabilities=%d, read=%d, updated=%d, errors=%d)\n",
          pdu_session_id,
          answer.num_capabilities,
          answer.num_statuses,
          answer.num_updates,
          answer.num_status_errors + answer.num_update_errors);
  }
  return true;
}

bool dstt_manage_port(const nr_ue_nas_t *nas, uint8_t pdu_session_id, const manage_port_command_msg_t *msg, byte_array_t *complete)
{
  UNUSED(nas);
  if (msg->num_ops == 0)
    return false;
  return answer_from_held_command(pdu_session_id, msg, complete);
}
