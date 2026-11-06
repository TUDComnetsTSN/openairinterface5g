/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/*!
 * \brief Contents of the Port management information container (TS 24.501 §9.11.4.27): the port management
 *        service (PMS) messages of TS 24.539 clause 8 that the UE exchanges with the DS-TT
 */

#ifndef PORT_MANAGEMENT_INFORMATION_CONTAINER_H_
#define PORT_MANAGEMENT_INFORMATION_CONTAINER_H_

#include <stdbool.h>
#include <stdint.h>
#include "common/utils/ds/byte_array.h"
#include "fgs_nas_utils.h"

/* Port management service message types - TS 24.539 Table 9.1.1 */
#define PMS_MANAGE_PORT_COMMAND 0x01
#define PMS_MANAGE_PORT_COMPLETE 0x02
#define PMS_PORT_MANAGEMENT_CAPABILITY 0x06

/* Operation codes of the port management list - TS 24.539 Table 9.2.1 */
// clang-format off
#define PMS_OP_GET_CAPABILITIES            0x01 /* operation code only */
#define PMS_OP_READ_PARAMETER              0x02 /* + port parameter name */
#define PMS_OP_SET_PARAMETER               0x03 /* + port parameter name, length, value */
#define PMS_OP_SUBSCRIBE_NOTIFY            0x04 /* + port parameter name */
#define PMS_OP_UNSUBSCRIBE                 0x05 /* + port parameter name */
#define PMS_OP_SELECTIVE_READ              0x06 /* + port parameter name, length, value */
#define PMS_OP_SELECTIVE_SUBSCRIBE_NOTIFY  0x07 /* + port parameter name, length, value */
#define PMS_OP_SELECTIVE_UNSUBSCRIBE       0x08 /* + port parameter name, length, value */
#define PMS_OP_DELETE_PARAMETER_ENTRY      0x09 /* + port parameter name, length, value */
// clang-format on

/* Port parameter names - TS 24.539 Table 9.2.1 (8000H to FFFFH are deployment specific) */
#define PMS_PARAM_PTP_INSTANCE_LIST 0x00E9

/* PTP instance parameter names - TS 24.539 Table 9.15.1 */
#define PTP_PARAM_PTP_PROFILE 0x0001
#define PTP_PARAM_CLOCK_IDENTITY 0x0006
#define PTP_PARAM_DOMAIN_NUMBER 0x000C
#define PTP_PARAM_SDO_ID 0x000D
#define PTP_PARAM_INSTANCE_ENABLE 0x000E
#define PTP_PARAM_PTP_PORT_ENABLED 0x0021
/* Value lengths of these PTP instance parameters - TS 24.539 Table 9.15.1 */
#define PTP_PROFILE_LEN 1
#define PTP_CLOCK_IDENTITY_LEN 8
#define PTP_DOMAIN_NUMBER_LEN 4
#define PTP_SDO_ID_LEN 4
#define PTP_BOOLEAN_LEN 1 /* defaultDS.instanceEnable, portDS.ptpPortEnabled */

/* Port management service causes of a port parameter error - TS 24.539 Tables 9.4.1 and 9.5.1 */
#define PMS_CAUSE_PARAMETER_NOT_SUPPORTED 0x01
#define PMS_CAUSE_PARAMETER_VALUE_UNAVAILABLE 0x03 /* port status only */

/* MANAGE PORT COMPLETE optional IE identifiers - TS 24.539 Table 8.2.1.1 */
#define FOREACH_PMS_COMPLETE_IEI(IEI_DEF)                                          \
  IEI_DEF(IEI_PMS_PORT_MGMT_CAPABILITY, 0x70) /* Port management capability 9.3 */ \
  IEI_DEF(IEI_PMS_PORT_STATUS, 0x71) /* Port status 9.4 */                         \
  IEI_DEF(IEI_PMS_PORT_UPDATE_RESULT, 0x72) /* Port update result 9.5 */

static const text_info_t pms_complete_iei_text_desc[] = {FOREACH_PMS_COMPLETE_IEI(TO_TEXT)};

typedef enum { FOREACH_PMS_COMPLETE_IEI(TO_ENUM) } pms_complete_IEI_t;

/* PTP instance parameter - TS 24.539 Figure 9.15.4 */
typedef struct {
  uint16_t name;
  byte_array_t value;
} ptp_instance_param_t;

/* PTP instance - TS 24.539 Figure 9.15.2 */
typedef struct {
  uint16_t id;
  int num_params;
  ptp_instance_param_t *params;
} ptp_instance_t;

/* Operation of the port management list - TS 24.539 Figures 9.2.3 to 9.2.5.
 * instances is decoded from value for a Set parameter operation on the PTP instance list (00E9H) */
typedef struct {
  uint8_t code;
  uint16_t name;
  byte_array_t value;
  int num_instances;
  ptp_instance_t *instances;
} pms_operation_t;

/* MANAGE PORT COMMAND - TS 24.539 Table 8.1.1.1. The arrays are sized from the message. */
typedef struct {
  int num_ops;
  pms_operation_t *ops;
} manage_port_command_msg_t;

/* Port parameter status - TS 24.539 Figure 9.4.3 */
typedef struct {
  uint16_t name;
  byte_array_t value;
} port_param_status_t;

/* Port parameter update - TS 24.539 Figures 9.5.3 and 9.5.7 */
typedef struct {
  uint16_t name;
  byte_array_t value;
} port_param_update_t;

/* Port parameter error - TS 24.539 Figures 9.4.5 and 9.5.5 */
typedef struct {
  uint16_t name;
  uint8_t cause;
} port_param_error_t;

/* MANAGE PORT COMPLETE - TS 24.539 Table 8.2.1.1. Each optional IE is encoded when it has an entry.
 * The arrays and values are borrowed: the encoder copies them. */
typedef struct {
  // Port management capability (9.3): the supported port parameter names
  int num_capabilities;
  const uint16_t *capabilities;
  // Port status (9.4)
  int num_statuses;
  const port_param_status_t *statuses;
  int num_status_errors;
  const port_param_error_t *status_errors;
  // Port update result (9.5)
  int num_updates;
  const port_param_update_t *updates;
  int num_update_errors;
  const port_param_error_t *update_errors;
} manage_port_complete_msg_t;

/* PORT MANAGEMENT CAPABILITY - TS 24.539 Table 8.6.1.1, §9.3. names is borrowed. */
typedef struct {
  int num_names;
  const uint16_t *names;
} port_management_capability_msg_t;

/**
 * @brief Decode a MANAGE PORT COMMAND (TS 24.539 §8.1.1)
 * @param msg filled on success, left empty on failure; free it with free_manage_port_command()
 * @return the octets consumed, or -1 when the message is ignored as a whole (TS 24.539 §7.2.1, §7.3, §7.4)
 */
int decode_manage_port_command(manage_port_command_msg_t *msg, const uint8_t *buf, uint32_t len);
void free_manage_port_command(manage_port_command_msg_t *msg);
bool eq_manage_port_command(const manage_port_command_msg_t *a, const manage_port_command_msg_t *b);

/** @brief Octets encode_manage_port_complete() writes for msg */
uint32_t get_len_manage_port_complete(const manage_port_complete_msg_t *msg);
/** @brief Encode a MANAGE PORT COMPLETE (TS 24.539 §8.2.1, §9.3, §9.4, §9.5), -1 if msg does not fit the IE limits or len */
int encode_manage_port_complete(const manage_port_complete_msg_t *msg, uint8_t *buf, uint32_t len);

/** @brief Octets encode_port_management_capability() writes for msg */
uint32_t get_len_port_management_capability(const port_management_capability_msg_t *msg);
/** @brief Encode a PORT MANAGEMENT CAPABILITY (TS 24.539 §8.6.1, §9.3) */
int encode_port_management_capability(const port_management_capability_msg_t *msg, uint8_t *buf, uint32_t len);

/** @brief Return the parameter of a PTP instance with this name, or NULL */
const ptp_instance_param_t *get_ptp_instance_param(const ptp_instance_t *instance, uint16_t name);

#endif /* PORT_MANAGEMENT_INFORMATION_CONTAINER_H_ */
