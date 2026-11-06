/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief PDU session modification complete procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include "MessageType.h"
#include "common/utils/ds/byte_array.h"
#include "fgs_nas_utils.h"

#ifndef PDU_SESSION_MODIFICATION_COMPLETE_H_
#define PDU_SESSION_MODIFICATION_COMPLETE_H_

/* PDU Session Modification Complete optional IE identifiers - TS 24.501 Table 8.3.10.1.1 */
#define FOREACH_MOD_COMPLETE_IEI(IEI_DEF) \
  IEI_DEF(IEI_MOD_COMPLETE_PORT_MGMT_INFO_CONT, 0x74) /* Port management information container 9.11.4.27 */

static const text_info_t mod_complete_iei_text_desc[] = {FOREACH_MOD_COMPLETE_IEI(TO_TEXT)};

typedef enum { FOREACH_MOD_COMPLETE_IEI(TO_ENUM) } pduSessionModificationComplete_IEI_t;

/*
 * Message name: PDU session modification complete
 * Description: The PDU SESSION MODIFICATION COMPLETE message is sent by the UE to the SMF
 *              to acknowledge the PDU SESSION MODIFICATION COMMAND message.
 *              See table 8.3.10.1.1 of 3GPP TS 24.501.
 * Significance: dual
 * Direction: UE to network
 */

typedef struct pdu_session_modification_complete_msg_tag {
  /* Mandatory fields */
  uint8_t protocoldiscriminator;
  uint8_t pdusessionid;
  uint8_t pti;
  MessageType pdusessionmodificationcompletemsgtype;
  /* Optional fields */
  // Port management information container: the DS-TT answer (TS 24.501 §8.3.10.3)
  byte_array_t pmic;
  bool pmic_present;
} pdu_session_modification_complete_msg;

/** @brief Octets encode_pdu_session_modification_complete() writes for the message */
uint32_t get_len_pdu_session_modification_complete(const pdu_session_modification_complete_msg *pdusessionmodificationcomplete);
int encode_pdu_session_modification_complete(const pdu_session_modification_complete_msg *pdusessionmodificationcomplete,
                                             uint8_t *buffer,
                                             uint32_t len);

#endif /* ! defined(PDU_SESSION_MODIFICATION_COMPLETE_H_) */
