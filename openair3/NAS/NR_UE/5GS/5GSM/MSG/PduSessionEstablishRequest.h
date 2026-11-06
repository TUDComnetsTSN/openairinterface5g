/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief pdu session establishment request procedures
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <netinet/ether.h>
#include "MessageType.h"
#include "common/utils/ds/byte_array.h"
#include "fgs_nas_utils.h"

#ifndef PDU_SESSION_ESTABLISHMENT_REQUEST_H_
#define PDU_SESSION_ESTABLISHMENT_REQUEST_H_

/* PDU Session Establishment Request optional IE identifiers - TS 24.501 Table 8.3.1.1.1 */
#define FOREACH_REQ_IEI(IEI_DEF)                                                       \
  IEI_DEF(IEI_REQ_5GSM_CAPABILITY, 0x28) /* 5GSM capability 9.11.4.1 */                \
  IEI_DEF(IEI_REQ_DSTT_MAC_ADDR, 0x6E) /* DS-TT Ethernet port MAC address 9.11.4.25 */ \
  IEI_DEF(IEI_REQ_PORT_MGMT_INFO_CONT, 0x74) /* Port management information container 9.11.4.27 */

static const text_info_t req_iei_text_desc[] = {FOREACH_REQ_IEI(TO_TEXT)};

typedef enum { FOREACH_REQ_IEI(TO_ENUM) } pduSessionEstablishmentRequest_IEI_t;

/* 5GSM capability octet 3, TPMIC (bit 8) - TS 24.501 Table 9.11.4.1.1 */
#define FGSM_CAPABILITY_TPMIC 0x80

/*
 * Message name: pdu session establishment request
 * Description: The PDU SESSION ESTABLISHMENT REQUEST message is sent by the UE to the SMF to initiate establishment of a PDU
 * session. See table 8.3.1.1.1. Significance: dual Direction: UE to network
 */

typedef struct pdu_session_establishment_request_msg_tag {
  /* Mandatory fields */
  uint8_t protocoldiscriminator;
  uint8_t pdusessionid;
  uint8_t pti;
  MessageType pdusessionestblishmsgtype;
  uint16_t maxdatarate;
  uint8_t pdusessiontype;
  /* Optional fields */
  // 5GSM capability, octet 3 (TS 24.501 §8.3.1.5)
  uint8_t fgsm_capability;
  bool fgsm_capability_present;
  // DS-TT Ethernet port MAC address (TS 24.501 §8.3.1.11)
  uint8_t dstt_mac[ETH_ALEN];
  bool dstt_mac_present;
  // Port management information container: a TS 24.539 message from the DS-TT (TS 24.501 §8.3.1.13)
  byte_array_t pmic;
  bool pmic_present;
} pdu_session_establishment_request_msg;

/** @brief Octets encode_pdu_session_establishment_request() writes for msg */
uint32_t get_len_pdu_session_establishment_request(const pdu_session_establishment_request_msg *msg);
int encode_pdu_session_establishment_request(const pdu_session_establishment_request_msg *msg, uint8_t *buffer, uint32_t len);

#endif /* ! defined(PDU_SESSION_ESTABLISHMENT_REQUEST_H_) */
