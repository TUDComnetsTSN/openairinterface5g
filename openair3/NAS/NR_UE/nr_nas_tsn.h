/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_NAS_TSN_H
#define NR_NAS_TSN_H

#include <stdbool.h>
#include <stdint.h>
#include <netinet/ether.h>
#include "common/utils/ds/byte_array.h"
#include "PortManagementInformationContainer.h"
#include "nr_nas_msg.h"

/* What the DS-TT of a PDU session hands the UE for the PDU SESSION ESTABLISHMENT REQUEST (TS 24.501 §6.4.1.2 b) d)) */
typedef struct {
  uint8_t mac[ETH_ALEN]; /* DS-TT Ethernet port MAC address */
  byte_array_t pmic; /* PORT MANAGEMENT CAPABILITY message, freed by the caller with free_byte_array() */
} dstt_establishment_info_t;

/**
 * @brief DS-TT port MAC address and port management capabilities for the PDU SESSION ESTABLISHMENT REQUEST
 * @return false when the PDU session has no DS-TT: the UE leaves TPMIC at 0 and includes neither 0x6E nor 0x74
 */
bool dstt_get_establishment_info(const nr_ue_nas_t *nas, const pdu_session_config_t *pdu, dstt_establishment_info_t *out);

/** @brief Drop the TSN state of a PDU session (held MANAGE PORT COMMAND, TPMIC), as at establishment or release */
void nr_nas_tsn_reset_session(nr_ue_nas_t *nas, int pdu_session_id);

/**
 * @brief Decode the PMIC of a PDU SESSION MODIFICATION COMMAND and hold it for the PDU session (TS 24.501 §6.3.2.3)
 * @return the MANAGE PORT COMMAND now held, or NULL when the PMIC is ignored and what was held is unchanged
 */
const manage_port_command_msg_t *nr_nas_tsn_hold_port_command(nr_ue_nas_t *nas, int pdu_session_id, const byte_array_t *pmic);

/**
 * @brief Run a MANAGE PORT COMMAND at the DS-TT of the PDU session and return its MANAGE PORT COMPLETE in *complete,
 *        allocated here and freed by the caller with free_byte_array()
 * @return false when the DS-TT gives no answer
 */
bool dstt_manage_port(const nr_ue_nas_t *nas, uint8_t pdu_session_id, const manage_port_command_msg_t *msg, byte_array_t *complete);

#endif /* NR_NAS_TSN_H */
