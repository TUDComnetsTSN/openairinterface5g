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

/* Length of a TLV-E length field (TS 24.501 Table 8.3.9.1.1) */
#define TLV_E_LENGTH_SIZE 2
/* Value part of Session-AMBR: length, then DL and UL unit and rate (TS 24.501 Figure 9.11.4.14.1) */
#define SESSION_AMBR_IE_VALUE_LEN 7

/** @brief True when n octets are left before end */
static bool has_octets(const uint8_t *cur, const uint8_t *end, uint32_t n)
{
  return cur <= end && n <= (uint32_t)(end - cur);
}

/** @brief Length of the TLV-E element at cur, length field included, or -1 if it does not fit before end */
static int get_tlv_e_len(const uint8_t *cur, const uint8_t *end)
{
  if (!has_octets(cur, end, TLV_E_LENGTH_SIZE))
    return -1;
  const uint32_t len = TLV_E_LENGTH_SIZE + ((cur[0] << 8) | cur[1]);
  return has_octets(cur, end, len) ? (int)len : -1;
}

/** @brief An optional IE that runs past the end of the message is treated as not present (TS 24.501 §7.7.1).
 *         It is the last IE, so decoding stops there: returns the end of the message. */
static uint8_t *stop_at_truncated_ie(uint8_t iei, uint8_t *end)
{
  LOG_W(NAS,
        "PDU SESSION MODIFICATION COMMAND - IEI 0x%02x longer than the message, treated as not present (TS 24.501 7.7.1)\n",
        iei);
  return end;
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
  uint8_t *end = buffer + msg_length;

  /* All IEs are optional in PDU Session Modification Command */
  while (curPtr < end) {
    uint8_t psmc_iei = *curPtr++;
    LOG_T(NAS, "PDU SESSION MODIFICATION COMMAND - Received IEI 0x%02x\n", psmc_iei);

    switch (psmc_iei) {
      case IEI_MOD_5GSM_CAUSE:
        if (!has_octets(curPtr, end, 1)) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        psmc_msg->cause = *curPtr++;
        psmc_msg->cause_present = true;
        LOG_I(NAS, "Received PDU Session Modification Command, 5GSM cause: 0x%02x\n", psmc_msg->cause);
        break;

      case IEI_MOD_SESSION_AMBR:
        if (!has_octets(curPtr, end, SESSION_AMBR_IE_VALUE_LEN)) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        psmc_msg->sess_ambr.length = *curPtr++;
        psmc_msg->sess_ambr.unit_dl = *curPtr++;
        GET_SHORT(curPtr, psmc_msg->sess_ambr.sess_dl);
        curPtr += sizeof(psmc_msg->sess_ambr.sess_dl);
        psmc_msg->sess_ambr.unit_ul = *curPtr++;
        GET_SHORT(curPtr, psmc_msg->sess_ambr.sess_ul);
        curPtr += sizeof(psmc_msg->sess_ambr.sess_ul);
        psmc_msg->sess_ambr_present = true;
        LOG_I(NAS,
              "Received PDU Session Modification Command, Session-AMBR: DL unit=%d rate=%d, UL unit=%d rate=%d\n",
              psmc_msg->sess_ambr.unit_dl,
              psmc_msg->sess_ambr.sess_dl,
              psmc_msg->sess_ambr.unit_ul,
              psmc_msg->sess_ambr.sess_ul);
        break;

      case IEI_MOD_RQ_TIMER_VALUE:
        if (!has_octets(curPtr, end, 1)) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        curPtr++; /* TS 24.008 10.5.7.3 - skip for now */
        break;

      case IEI_MOD_ALWAYSON_PDU:
      case IEI_MOD_ALWAYSON_PDU | 0x01: /* APSI flag (bit 1) set */
        break;

      case IEI_MOD_AUTH_QOS_RULES: {
        if (get_tlv_e_len(curPtr, end) < 0) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        auth_qos_rule_t *qos_rules = &psmc_msg->qos_rules;
        // Length of the rule IEs (2 octets)
        GET_SHORT(curPtr, qos_rules->length);
        curPtr += sizeof(qos_rules->length);

        /* Decode rule IEs as long as the total length of all IEs is not reached */
        uint16_t rules_tot_len = 0;
        int rule_idx = 0;

        while (rules_tot_len < qos_rules->length && rule_idx < MAX_NUM_QOS_RULES) {
          qos_rules->rule[rule_idx] = decode_qos_rule(curPtr);

          uint16_t rule_len = get_len_qos_rule(&qos_rules->rule[rule_idx]);
          rules_tot_len += rule_len;
          curPtr += rule_len;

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
        psmc_msg->qos_rules.num_rules = rule_idx;
        psmc_msg->qos_rules_present = true;
        break;
      }

      case IEI_MOD_MAPPED_EPS: {
        const int ie_len = get_tlv_e_len(curPtr, end);
        if (ie_len < 0) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        curPtr += ie_len; // not decoded
        break;
      }

      /* The TLV-E IEs below advance by the length get_tlv_e_len() checked, and keep the first of repeated IEs
       * (TS 24.501 §7.6.3) */
      case IEI_MOD_AUTH_QOS_DESC: {
        const int ie_len = get_tlv_e_len(curPtr, end);
        if (ie_len < 0) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        if (!psmc_msg->qos_fd_present) {
          psmc_msg->qos_fd_ie.length = ie_len - TLV_E_LENGTH_SIZE;
          psmc_msg->qos_fd_present = true;
        }
        curPtr += ie_len;
        break;
      }

      case IEI_MOD_EXT_CONF_OPT: {
        const int ie_len = get_tlv_e_len(curPtr, end);
        if (ie_len < 0) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        if (!psmc_msg->ext_pp_present) {
          psmc_msg->ext_pp_ie.length = ie_len - TLV_E_LENGTH_SIZE;
          psmc_msg->ext_pp_present = true;
        }
        curPtr += ie_len;
        break;
      }

      case IEI_MOD_PORT_MGMT_INFO_CONT: {
        const int ie_len = get_tlv_e_len(curPtr, end);
        if (ie_len < 0) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        const uint32_t contents_len = ie_len - TLV_E_LENGTH_SIZE;
        if (psmc_msg->pmic_present) {
          LOG_W(NAS,
                "PDU SESSION MODIFICATION COMMAND - repeated Port management information container ignored (TS 24.501 7.6.3)\n");
        } else if (contents_len == 0) {
          /* At least one octet of contents (TS 24.501 §9.11.4.27), else not present (TS 24.501 §7.7.1) */
          LOG_W(NAS,
                "PDU SESSION MODIFICATION COMMAND - empty Port management information container treated as not present (TS 24.501 "
                "7.7.1)\n");
        } else {
          psmc_msg->pmic = create_byte_array(contents_len, curPtr + TLV_E_LENGTH_SIZE);
          psmc_msg->pmic_present = true;
          LOG_I(NAS, "Received PDU Session Modification Command, Port management information container: %u octets\n", contents_len);
        }
        curPtr += ie_len;
        break;
      }

      default: {
        /* Skip an unknown IE (TS 24.501 §7.6.1). Its format follows from the IEI as in Table 8.3.9.1.1:
         * 8- to F- are 1 octet (type 1 or 2), 7X are TLV-E, the others TLV */
        int ie_len = 0;
        if ((psmc_iei & 0x80) == 0) {
          if ((psmc_iei & 0xF0) == 0x70)
            ie_len = get_tlv_e_len(curPtr, end);
          else
            ie_len = has_octets(curPtr, end, 1) && has_octets(curPtr, end, 1 + *curPtr) ? 1 + *curPtr : -1;
        }
        if (ie_len < 0) {
          curPtr = stop_at_truncated_ie(psmc_iei, end);
          break;
        }
        LOG_W(NAS, "PDU SESSION MODIFICATION COMMAND - Unknown IEI 0x%02x ignored (TS 24.501 7.6.1)\n", psmc_iei);
        curPtr += ie_len;
        break;
      }
    }
  }

  /* Only the QoS rules decoding can step past the end of its IE */
  return curPtr == end ? curPtr - buffer : -1;
}

void free_pdu_session_modification_command(pdu_session_modification_command_msg_t *psmc_msg)
{
  FREE_AND_ZERO_BYTE_ARRAY(psmc_msg->pmic);
  psmc_msg->pmic_present = false;
}
