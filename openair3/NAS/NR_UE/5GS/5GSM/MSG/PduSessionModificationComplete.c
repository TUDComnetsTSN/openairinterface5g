/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief PDU session modification complete procedures
 */

#include "PduSessionModificationComplete.h"
#include <stdint.h>
#include <string.h>
#include "TLVEncoder.h"

/* Mandatory part: protocol discriminator, PDU session ID, PTI, message type (TS 24.501 Table 8.3.10.1.1) */
#define PDU_SESSION_MODIFICATION_COMPLETE_MIN_LEN 4
/* TLV-E header: IEI and a 2-octet length */
#define TLV_E_HEADER_LEN 3

uint32_t get_len_pdu_session_modification_complete(const pdu_session_modification_complete_msg *pdusessionmodificationcomplete)
{
  const bool has_pmic = pdusessionmodificationcomplete->pmic_present;
  return PDU_SESSION_MODIFICATION_COMPLETE_MIN_LEN + (has_pmic ? TLV_E_HEADER_LEN + pdusessionmodificationcomplete->pmic.len : 0);
}

int encode_pdu_session_modification_complete(const pdu_session_modification_complete_msg *pdusessionmodificationcomplete,
                                             uint8_t *buffer,
                                             uint32_t len)
{
  const byte_array_t *pmic = &pdusessionmodificationcomplete->pmic;
  const bool has_pmic = pdusessionmodificationcomplete->pmic_present;
  if (has_pmic && (pmic->len == 0 || pmic->len > UINT16_MAX)) {
    return -1;
  }
  if (len < get_len_pdu_session_modification_complete(pdusessionmodificationcomplete)) {
    return -1;
  }

  int encoded = 0;

  *(buffer + encoded) = pdusessionmodificationcomplete->protocoldiscriminator;
  encoded++;
  *(buffer + encoded) = pdusessionmodificationcomplete->pdusessionid;
  encoded++;
  *(buffer + encoded) = pdusessionmodificationcomplete->pti;
  encoded++;
  *(buffer + encoded) = pdusessionmodificationcomplete->pdusessionmodificationcompletemsgtype;
  encoded++;

  /* Port management information container, TLV-E (TS 24.501 §9.11.4.27) */
  if (has_pmic) {
    *(buffer + encoded) = IEI_MOD_COMPLETE_PORT_MGMT_INFO_CONT;
    encoded++;
    IES_ENCODE_U16(buffer, encoded, pmic->len);
    memcpy(buffer + encoded, pmic->buf, pmic->len);
    encoded += pmic->len;
  }

  return encoded;
}
