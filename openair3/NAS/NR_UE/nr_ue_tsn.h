/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_UE_TSN_H
#define NR_UE_TSN_H

#include <stdbool.h>
#include "PortManagementInformationContainer.h"

/* TSN state of one PDU session at the UE, on the side of its DS-TT (TS 24.501 §6.3.2.3, §6.4.1.2) */
typedef struct nas_ue_pdu_tsn_s {
  bool tpmic; /* TPMIC sent in the PDU SESSION ESTABLISHMENT REQUEST of this PDU session */
  manage_port_command_msg_t *port_command; /* last MANAGE PORT COMMAND accepted for the DS-TT, NULL before */
} nas_ue_pdu_tsn_t;

#endif /* NR_UE_TSN_H */
