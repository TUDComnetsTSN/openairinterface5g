/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief pdu session establishment request procedures
 */

#include "PduSessionEstablishRequest.h"
#include <stdint.h>
#include <string.h>
#include "TLVEncoder.h"

/* Mandatory part and PDU session type (TS 24.501 Table 8.3.1.1.1) */
#define PDU_SESSION_ESTABLISHMENT_REQUEST_MIN_LEN 7
/* 5GSM capability with octet 3 only: IEI, length, octet 3 (TS 24.501 §9.11.4.1) */
#define FGSM_CAPABILITY_IE_LEN 3
/* TLV header: IEI and a 1-octet length */
#define TLV_HEADER_LEN 2
/* TLV-E header: IEI and a 2-octet length */
#define TLV_E_HEADER_LEN 3
/* PMIC in this message: TLV-E of 8 to 65538 octets, so 5 octets of contents or more (TS 24.501 Table 8.3.1.1.1) */
#define PMIC_MIN_CONTENTS_LEN 5

uint32_t get_len_pdu_session_establishment_request(const pdu_session_establishment_request_msg *msg)
{
  return PDU_SESSION_ESTABLISHMENT_REQUEST_MIN_LEN + (msg->fgsm_capability_present ? FGSM_CAPABILITY_IE_LEN : 0)
         + (msg->dstt_mac_present ? TLV_HEADER_LEN + ETH_ALEN : 0) + (msg->pmic_present ? TLV_E_HEADER_LEN + msg->pmic.len : 0);
}

int encode_pdu_session_establishment_request(const pdu_session_establishment_request_msg *msg, uint8_t *buffer, uint32_t len)
{
  if (msg->pmic_present && (msg->pmic.len < PMIC_MIN_CONTENTS_LEN || msg->pmic.len > UINT16_MAX)) {
    return -1;
  }
  if (len < get_len_pdu_session_establishment_request(msg)) {
    return -1;
  }

  int encoded = 0;

  *(buffer + encoded) = msg->protocoldiscriminator;
  encoded++;
  *(buffer + encoded) = msg->pdusessionid;
  encoded++;
  *(buffer + encoded) = msg->pti;
  encoded++;
  *(buffer + encoded) = msg->pdusessionestblishmsgtype;
  encoded++;

  IES_ENCODE_U16(buffer, encoded, msg->maxdatarate);
  *(buffer + encoded) = msg->pdusessiontype;
  encoded++;

  /* Optional IEs in the order of TS 24.501 Table 8.3.1.1.1 */
  if (msg->fgsm_capability_present) {
    *(buffer + encoded++) = IEI_REQ_5GSM_CAPABILITY;
    *(buffer + encoded++) = FGSM_CAPABILITY_IE_LEN - TLV_HEADER_LEN;
    *(buffer + encoded++) = msg->fgsm_capability;
  }
  if (msg->dstt_mac_present) {
    *(buffer + encoded++) = IEI_REQ_DSTT_MAC_ADDR;
    *(buffer + encoded++) = ETH_ALEN;
    memcpy(buffer + encoded, msg->dstt_mac, ETH_ALEN);
    encoded += ETH_ALEN;
  }
  if (msg->pmic_present) {
    *(buffer + encoded++) = IEI_REQ_PORT_MGMT_INFO_CONT;
    IES_ENCODE_U16(buffer, encoded, msg->pmic.len);
    memcpy(buffer + encoded, msg->pmic.buf, msg->pmic.len);
    encoded += msg->pmic.len;
  }

  return encoded;
}
