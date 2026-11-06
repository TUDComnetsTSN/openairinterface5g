/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <netinet/in.h>
#include <arpa/inet.h>
#include "PduSessionModificationCommand.h"
#include "fgsm_lib.h"
#include "common/utils/LOG/log.h"
#include "common/utils/utils.h"
#include "fgs_nas_utils.h"

/* Length field of a TLV-E IE (TS 24.501 Table 8.3.9.1.1) */
#define TLV_E_LENGTH_SIZE 2
/* QoS rule: identifier and 2-octet length, then at least the octet with the rule operation code (TS 24.501 §9.11.4.13) */
#define QOS_RULE_HEADER_LEN 3
/* Session-AMBR contents, an IE of 8 octets: DL unit, DL rate, UL unit, UL rate (TS 24.501 §9.11.4.14) */
#define SESSION_AMBR_CONTENTS_LEN 6

/**
 * @brief Decode the Session-AMBR IE (9.11.4.14 of 3GPP TS 24.501) that starts after its IEI at *cur, and leave *cur
 *        at the end of the IE
 * @return 0, or -1 if the IE runs past the end of the message
 */
static int decode_mod_session_ambr(pdu_session_modification_command_msg_t *psmc_msg, uint8_t **cur, const uint8_t *end)
{
  uint8_t *curPtr = *cur;
  if (curPtr >= end || *curPtr >= end - curPtr) {
    LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - Session-AMBR IE truncated\n");
    return -1;
  }
  const uint8_t ie_len = *curPtr++;
  *cur = curPtr + ie_len;
  if (ie_len != SESSION_AMBR_CONTENTS_LEN) {
    /* A syntactically incorrect optional IE is treated as not present (TS 24.501 §7.7.1) */
    LOG_W(NAS,
          "PDU SESSION MODIFICATION COMMAND - Session-AMBR of length %u instead of %d ignored\n",
          ie_len,
          SESSION_AMBR_CONTENTS_LEN);
    return 0;
  }
  if (psmc_msg->sess_ambr_present) {
    LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - repeated Session-AMBR ignored (TS 24.501 7.6.3)\n");
    return 0;
  }
  session_ambr_t *ambr = &psmc_msg->sess_ambr;
  ambr->length = ie_len;
  ambr->unit_dl = curPtr[0];
  ambr->sess_dl = (curPtr[1] << 8) | curPtr[2];
  ambr->unit_ul = curPtr[3];
  ambr->sess_ul = (curPtr[4] << 8) | curPtr[5];
  psmc_msg->sess_ambr_present = true;
  LOG_I(NAS,
        "Received PDU Session Modification Command, Session-AMBR: DL unit=%d rate=%d, UL unit=%d rate=%d\n",
        ambr->unit_dl,
        ambr->sess_dl,
        ambr->unit_ul,
        ambr->sess_ul);
  return 0;
}

/**
 * @brief Decode the QoS rules IE (9.11.4.13 of 3GPP TS 24.501) that starts after its IEI at *cur.
 *        Every rule is checked against the end of the IE before it is decoded, and *cur is left at the end of the IE.
 * @return 0, or -1 if the IE runs past the end of the message
 */
static int decode_mod_qos_rules(pdu_session_modification_command_msg_t *psmc_msg, uint8_t **cur, const uint8_t *end)
{
  uint8_t *curPtr = *cur;
  if (end - curPtr < TLV_E_LENGTH_SIZE) {
    LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - QoS rules IE truncated\n");
    return -1;
  }
  const uint16_t ie_len = (curPtr[0] << 8) | curPtr[1];
  curPtr += TLV_E_LENGTH_SIZE;
  if (ie_len > end - curPtr) {
    LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - QoS rules IE length %u, %td octets left\n", ie_len, end - curPtr);
    return -1;
  }
  uint8_t *ie_end = curPtr + ie_len;
  *cur = ie_end;
  if (psmc_msg->qos_rules_present) {
    LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - repeated QoS rules IE ignored (TS 24.501 7.6.3)\n");
    return 0;
  }

  auth_qos_rule_t *qos_rules = &psmc_msg->qos_rules;
  qos_rules->length = ie_len;
  int rule_idx = 0;
  while (curPtr < ie_end && rule_idx < MAX_NUM_QOS_RULES) {
    const uint16_t rule_len = ie_end - curPtr > QOS_RULE_HEADER_LEN ? (curPtr[1] << 8) | curPtr[2] : 0;
    if (rule_len == 0 || rule_len > ie_end - curPtr - QOS_RULE_HEADER_LEN) {
      /* A syntactically incorrect optional IE is treated as not present (TS 24.501 §7.7.1) */
      LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - QoS rule %d does not fit in the QoS rules IE, IE ignored\n", rule_idx + 1);
      qos_rules->num_rules = 0;
      return 0;
    }
    qos_rules->rule[rule_idx] = decode_qos_rule(curPtr);
    curPtr += QOS_RULE_HEADER_LEN + rule_len;

    LOG_I(NAS,
          "Received PDU Session Modification Command, QoS Rule %d: op=%d qfi=%d dqr=%d nb_pf=%d (decoded %d filters)\n",
          qos_rules->rule[rule_idx].id,
          qos_rules->rule[rule_idx].oc,
          qos_rules->rule[rule_idx].qfi,
          qos_rules->rule[rule_idx].dqr,
          qos_rules->rule[rule_idx].nb_pf,
          qos_rules->rule[rule_idx].num_packet_filters);
    rule_idx++;
  }
  if (curPtr < ie_end)
    LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - QoS rules beyond %d ignored\n", MAX_NUM_QOS_RULES);
  qos_rules->num_rules = rule_idx;
  psmc_msg->qos_rules_present = true;
  return 0;
}

/**
 * @brief PDU session modification command (8.3.9 of 3GPP TS 24.501)
 *        network to UE
 */
int decode_pdu_session_modification_command(pdu_session_modification_command_msg_t *psmc_msg,
                                            uint8_t *buffer,
                                            uint32_t msg_length)
{
  uint8_t *curPtr = buffer;

  /* All IEs are optional in PDU Session Modification Command */
  while (curPtr < buffer + msg_length) {
    uint8_t psmc_iei = *curPtr++;
    LOG_T(NAS, "PDU SESSION MODIFICATION COMMAND - Received IEI 0x%02x\n", psmc_iei);

    switch (psmc_iei) {
      case IEI_MOD_5GSM_CAUSE:
        psmc_msg->cause = *curPtr++;
        psmc_msg->cause_present = true;
        LOG_I(NAS, "Received PDU Session Modification Command, 5GSM cause: 0x%02x\n", psmc_msg->cause);
        break;

      case IEI_MOD_SESSION_AMBR:
        if (decode_mod_session_ambr(psmc_msg, &curPtr, buffer + msg_length) < 0)
          return -1;
        break;

      case IEI_MOD_RQ_TIMER_VALUE:
        curPtr++; /* TS 24.008 10.5.7.3 - skip for now */
        break;

      case IEI_MOD_ALWAYSON_PDU:
      case IEI_MOD_ALWAYSON_PDU | 0x01: /* APSI flag (bit 1) set */
        break;

      case IEI_MOD_AUTH_QOS_RULES:
        if (decode_mod_qos_rules(psmc_msg, &curPtr, buffer + msg_length) < 0)
          return -1;
        break;

      case IEI_MOD_MAPPED_EPS: {
        uint16_t mapped_eps_length = 0;
        GET_SHORT(curPtr, mapped_eps_length);
        curPtr += (mapped_eps_length + sizeof(mapped_eps_length));
        break;
      }

      case IEI_MOD_AUTH_QOS_DESC: {
        GET_SHORT(curPtr, psmc_msg->qos_fd_ie.length);
        curPtr += (psmc_msg->qos_fd_ie.length + sizeof(psmc_msg->qos_fd_ie.length));
        psmc_msg->qos_fd_present = true;
        break;
      }

      case IEI_MOD_EXT_CONF_OPT: {
        GET_SHORT(curPtr, psmc_msg->ext_pp_ie.length);
        curPtr += (psmc_msg->ext_pp_ie.length + sizeof(psmc_msg->ext_pp_ie.length));
        psmc_msg->ext_pp_present = true;
        break;
      }

      default:
        LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - Unknown IEI 0x%02x\n", psmc_iei);
        return -1;
    }
  }

  return curPtr - buffer;
}
